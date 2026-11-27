const test = require("node:test");
const assert = require("node:assert/strict");
const {
  assertOrderStatusTransition,
  buildInvoiceRecord,
  combineOrderItems,
  createOrderLine,
  formatInvoiceNumber,
  formatOrderNumber,
  invoiceHasSRIAuthorization,
} = require("../src/domain");
const { detectImageFormat } = require("../src/image");
const { buildProductVariants } = require("../src/catalog");

test("combines repeated entries by product and variant", () => {
  assert.deepEqual(combineOrderItems([
    { productId: "product-a", variantId: "blue", quantity: 2 },
    { productId: "product-a", variantId: "red", quantity: 4 },
    { productId: "product-b", variantId: "standard", quantity: 1 },
    { productId: "product-a", variantId: "blue", quantity: 3 },
  ]), [
    { productId: "product-a", variantId: "blue", quantity: 5 },
    { productId: "product-a", variantId: "red", quantity: 4 },
    { productId: "product-b", variantId: "standard", quantity: 1 },
  ]);
});

test("rejects a combined quantity above the per-product limit", () => {
  assert.throws(
    () => combineOrderItems([
      { productId: "product-a", variantId: "blue", quantity: 80 },
      { productId: "product-a", variantId: "blue", quantity: 21 },
    ]),
    (error) => error.status === 400,
  );
});

test("calculates order lines from the stored product price in cents", () => {
  const productId = { toString: () => "product-a" };
  const warehouseId = { toString: () => "warehouse-a" };
  assert.deepEqual(createOrderLine({
    _id: productId,
    name: "Máscara",
    priceCents: 1235,
  }, { id: "blue", name: "Azul", imageUrl: "/mask-blue.jpg" }, {
    _id: warehouseId,
    name: "Almacén principal",
  }, 3), {
    productId,
    variantId: "blue",
    variantName: "Azul",
    warehouseId,
    warehouseName: "Almacén principal",
    name: "Máscara",
    imageUrl: "/mask-blue.jpg",
    quantity: 3,
    unitPriceCents: 1235,
    unitCostCents: null,
    subtotalCents: 3705,
  });
});

test("uses the discounted web price and snapshots product cost for sales reporting", () => {
  const line = createOrderLine({
    _id: "product-a",
    name: "Traje",
    priceCents: 1500,
    discountPriceCents: 1200,
    costPriceCents: 700,
  }, { id: "standard", name: "Estándar" }, {
    _id: "warehouse-a",
    name: "Almacén principal",
  }, 2);

  assert.equal(line.unitPriceCents, 1200);
  assert.equal(line.unitCostCents, 700);
  assert.equal(line.subtotalCents, 2400);
});

test("stores the selected warehouse and order total in the invoice snapshot", () => {
  const productId = { toString: () => "product-a" };
  const warehouseId = { toString: () => "warehouse-b" };
  const invoice = buildInvoiceRecord({
    orderNumber: "SC-000042",
    customerName: "Cliente",
    customerEmail: "cliente@example.com",
    customerPhone: "0991234567",
    shippingAddress: "Dirección de entrega",
    totalCents: 2500,
  }, [{
    productId,
    variantId: "blue",
    variantName: "Azul",
    warehouseId,
    warehouseName: "Almacén norte",
    name: "Máscara",
    quantity: 2,
    unitPriceCents: 1250,
    unitCostCents: 650,
    subtotalCents: 2500,
  }], { companyName: "SCUBATEC", logoUrl: "/uploads/logo.png" }, "SC-2026-000001", new Date("2026-01-01T10:00:00Z"), { name: "Admin" });

  assert.equal(invoice.number, "SC-2026-000001");
  assert.equal(invoice.orderNumber, "SC-000042");
  assert.equal(invoice.totalCents, 2500);
  assert.equal(invoice.items[0].warehouseId, warehouseId);
  assert.equal(invoice.items[0].quantity, 2);
  assert.equal(invoice.items[0].unitCostCents, 650);
  assert.equal(invoice.template.companyName, "SCUBATEC");
  assert.equal(invoice.template.logoUrl, "/uploads/logo.png");
  assert.equal(invoice.status, "issued");
});

test("formats internal invoice numbers with the SC prefix and a zero-padded sequence", () => {
  assert.equal(formatInvoiceNumber("SC", "2026", 42), "SC-2026-000042");
});

test("formats order numbers with the SC prefix and a zero-padded sequence", () => {
  assert.equal(formatOrderNumber(42), "SC-000042");
});

test("distinguishes internal invoices from SRI-authorized invoices", () => {
  assert.equal(invoiceHasSRIAuthorization({ status: "issued" }), false);
  assert.equal(invoiceHasSRIAuthorization({ sri: { status: "authorized", authorizationNumber: "123" } }), true);
  assert.equal(invoiceHasSRIAuthorization({ sriAuthorizationNumber: "123" }), true);
});

test("prevents cancelled orders from being reactivated", () => {
  assert.throws(
    () => assertOrderStatusTransition("cancelled", "confirmed"),
    (error) => error.status === 409,
  );
  assert.doesNotThrow(() => assertOrderStatusTransition("pending", "cancelled"));
});

test("detects supported image formats from their file signatures", () => {
  assert.deepEqual(detectImageFormat(Buffer.from([0xff, 0xd8, 0xff, 0x00])), { mimeType: "image/jpeg", extension: "jpg" });
  assert.deepEqual(detectImageFormat(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])), { mimeType: "image/png", extension: "png" });
  assert.deepEqual(detectImageFormat(Buffer.from("RIFFxxxxWEBP")), { mimeType: "image/webp", extension: "webp" });
  assert.deepEqual(detectImageFormat(Buffer.from("GIF89a")), { mimeType: "image/gif", extension: "gif" });
  assert.equal(detectImageFormat(Buffer.from("not an image")), null);
});

test("builds stable sellable combinations with optional option images", () => {
  const attributes = [
    { id: "color", name: "Color", options: [
      { id: "blue", name: "Azul", imageUrl: "/blue.jpg" },
      { id: "red", name: "Rojo" },
    ] },
    { id: "size", name: "Talla", options: [
      { id: "small", name: "S" },
      { id: "large", name: "L" },
    ] },
  ];
  const variants = buildProductVariants(attributes, "/sample.jpg");
  assert.equal(variants.length, 4);
  assert.equal(variants[0].name, "Color: Azul · Talla: S");
  assert.equal(variants[0].imageUrl, "/blue.jpg");
  assert.equal(variants[2].imageUrl, "/sample.jpg");
  assert.equal(new Set(variants.map((variant) => variant.id)).size, 4);
  assert.equal(buildProductVariants([attributes[0]], "/sample.jpg")[0].id, "blue");
  assert.deepEqual(buildProductVariants([], "/sample.jpg"), [{
    id: "default",
    name: "Estándar",
    optionIds: [],
    imageUrl: "/sample.jpg",
  }]);
});
