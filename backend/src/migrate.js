require("dotenv").config();
const { randomUUID } = require("node:crypto");
const { buildProductVariants } = require("./catalog");
const { closeDatabase, connectToDatabase } = require("./db");

async function migrate() {
  const db = await connectToDatabase();
  await Promise.all([
    db.collection("users").createIndex({ email: 1 }, { unique: true }),
    db.collection("products").createIndex({ active: 1, createdAt: -1 }),
    db.collection("warehouses").createIndex({ name: 1 }, { unique: true }),
    db.collection("warehouses").createIndex(
      { isDefault: 1 },
      { unique: true, partialFilterExpression: { isDefault: true } },
    ),
    db.collection("inventory").createIndex({ warehouseId: 1, productId: 1, variantId: 1 }, { unique: true }),
    db.collection("inventory").createIndex({ productId: 1, variantId: 1 }),
    db.collection("inventoryTransfers").createIndex({ createdAt: -1 }),
    db.collection("orders").createIndex({ createdAt: -1 }),
    db.collection("orders").createIndex({ userId: 1, createdAt: -1 }),
    db.collection("orders").createIndex({ status: 1, createdAt: -1 }),
    db.collection("orders").createIndex(
      { orderNumber: 1 },
      { unique: true, partialFilterExpression: { orderNumber: { $type: "string" } } },
    ),
    db.collection("orders").createIndex({ "invoice.issuedAt": 1 }, { sparse: true }),
  ]);
  const now = new Date();
  const warehouses = db.collection("warehouses");
  let warehouse = await warehouses.findOne({ isDefault: true });
  if (!warehouse) {
    warehouse = await warehouses.findOneAndUpdate(
      { name: "Almacén principal" },
      {
        $set: { isDefault: true },
        $setOnInsert: { name: "Almacén principal", location: "", active: true, createdAt: now, updatedAt: now },
      },
      { upsert: true, returnDocument: "after" },
    );
  }
  const products = await db.collection("products").find().toArray();
  const inventoryOperations = [];
  const productOperations = [];
  for (const product of products) {
    const previousVariants = product.variants?.length
      ? product.variants
      : [{ id: "default", name: "Estándar", imageUrl: product.imageUrl || "", stock: product.stock || 0 }];
    const productImageUrl = product.imageUrl || previousVariants.find((variant) => variant.imageUrl)?.imageUrl || "";
    let attributes = product.attributes || [];
    if (!attributes.length && previousVariants.some((variant) => variant.id !== "default")) {
      attributes = [{
        id: randomUUID(),
        name: "Opción",
        options: previousVariants.map((variant) => ({
          id: variant.id,
          name: variant.name,
          ...(variant.imageUrl ? { imageUrl: variant.imageUrl } : {}),
        })),
      }];
    }
    const variants = buildProductVariants(attributes, productImageUrl);
    const legacyStockByVariant = new Map(previousVariants.map((variant) => [variant.id, variant.stock || 0]));
    for (const variant of variants) {
      inventoryOperations.push({
        updateOne: {
          filter: { warehouseId: warehouse._id, productId: product._id, variantId: variant.id },
          update: {
            $setOnInsert: {
              warehouseId: warehouse._id,
              productId: product._id,
              variantId: variant.id,
              stock: Number.isInteger(legacyStockByVariant.get(variant.id))
                ? legacyStockByVariant.get(variant.id)
                : 0,
              createdAt: now,
            },
            $set: { updatedAt: now },
          },
          upsert: true,
        },
      });
    }
    productOperations.push({
      updateOne: {
        filter: { _id: product._id },
        update: {
          $set: {
            imageUrl: productImageUrl,
            attributes,
            variants,
            updatedAt: now,
          },
          $unset: { stock: "" },
        },
      },
    });
  }
  if (inventoryOperations.length) {
    await db.collection("inventory").bulkWrite(inventoryOperations, { ordered: false });
  }
  if (productOperations.length) {
    await db.collection("products").bulkWrite(productOperations, { ordered: false });
  }
  await db.collection("orders").updateMany(
    { "items.warehouseId": { $exists: false } },
    [{
      $set: {
        items: {
          $map: {
            input: "$items",
            as: "item",
            in: {
              $mergeObjects: [
                "$$item",
                {
                  variantId: { $ifNull: ["$$item.variantId", "default"] },
                  variantName: { $ifNull: ["$$item.variantName", "Estándar"] },
                  warehouseId: { $ifNull: ["$$item.warehouseId", warehouse._id] },
                  warehouseName: { $ifNull: ["$$item.warehouseName", warehouse.name] },
                },
              ],
            },
          },
        },
      },
    }],
  );
  console.log(`MongoDB database "${db.databaseName}" and indexes are ready.`);
}

migrate()
  .catch((error) => {
    console.error("MongoDB setup failed:", error.message);
    process.exitCode = 1;
  })
  .finally(closeDatabase);
