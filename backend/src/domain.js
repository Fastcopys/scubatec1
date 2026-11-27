function combineOrderItems(items) {
  const quantities = new Map();
  for (const item of items) {
    const key = `${item.productId}:${item.variantId}`;
    const quantity = (quantities.get(key)?.quantity || 0) + item.quantity;
    if (quantity > 100) {
      const error = new Error("La cantidad máxima por producto es 100.");
      error.status = 400;
      throw error;
    }
    quantities.set(key, { productId: item.productId, variantId: item.variantId, quantity });
  }
  return Array.from(quantities.values());
}

function createOrderLine(product, variant, warehouse, quantity) {
  const unitPriceCents = Number.isInteger(product.discountPriceCents)
    ? product.discountPriceCents
    : product.priceCents;
  return {
    productId: product._id,
    variantId: variant.id,
    variantName: variant.name,
    warehouseId: warehouse._id,
    warehouseName: warehouse.name,
    name: product.name,
    imageUrl: variant.imageUrl,
    quantity,
    unitPriceCents,
    unitCostCents: Number.isInteger(product.costPriceCents) ? product.costPriceCents : null,
    subtotalCents: unitPriceCents * quantity,
  };
}

function buildInvoiceRecord(order, items, template, number, issuedAt, issuedBy) {
  return {
    number,
    orderNumber: order.orderNumber || "",
    status: "issued",
    issuedAt,
    customerName: order.customerName,
    customerEmail: order.customerEmail,
    customerPhone: order.customerPhone,
    shippingAddress: order.shippingAddress,
    template: { ...template },
    issuedBy,
    items: items.map((item) => ({
      productId: item.productId,
      variantId: item.variantId || "default",
      variantName: item.variantName || "Estándar",
      warehouseId: item.warehouseId,
      warehouseName: item.warehouseName,
      name: item.name,
      quantity: item.quantity,
      unitPriceCents: item.unitPriceCents,
      unitCostCents: Number.isInteger(item.unitCostCents) ? item.unitCostCents : null,
      subtotalCents: item.subtotalCents,
    })),
    totalCents: order.totalCents,
  };
}

function invoiceHasSRIAuthorization(invoice) {
  return Boolean(
    invoice?.status === "authorized"
    || invoice?.sri?.status === "authorized"
    || invoice?.sri?.authorizationNumber
    || invoice?.sriAuthorizationNumber,
  );
}

function formatInvoiceNumber(prefix, year, sequential) {
  return `${prefix}-${year}-${String(sequential).padStart(6, "0")}`;
}

function formatOrderNumber(sequential) {
  return `SC-${String(sequential).padStart(6, "0")}`;
}

function assertOrderStatusTransition(currentStatus, nextStatus) {
  if (currentStatus === "cancelled" && nextStatus !== "cancelled") {
    const error = new Error("Un pedido cancelado no se puede reactivar.");
    error.status = 409;
    throw error;
  }
}

module.exports = {
  assertOrderStatusTransition,
  buildInvoiceRecord,
  combineOrderItems,
  createOrderLine,
  formatInvoiceNumber,
  formatOrderNumber,
  invoiceHasSRIAuthorization,
};
