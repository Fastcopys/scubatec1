require("dotenv").config();
const { closeDatabase, connectToDatabase } = require("./db");
const { formatOrderNumber } = require("./domain");

async function migrateOrderNumbers() {
  const db = await connectToDatabase();
  const orders = db.collection("orders");
  const counters = db.collection("counters");

  await orders.createIndex(
    { orderNumber: 1 },
    { unique: true, partialFilterExpression: { orderNumber: { $type: "string" } } },
  );

  const existingNumbers = await orders.find(
    { orderNumber: /^SC-\d+$/ },
    { projection: { orderNumber: 1 } },
  ).toArray();
  const highestNumber = existingNumbers.reduce((highest, order) => (
    Math.max(highest, Number(order.orderNumber.slice(3)) || 0)
  ), 0);
  await counters.updateOne(
    { _id: "order-number" },
    { $max: { value: highestNumber }, $setOnInsert: { createdAt: new Date() } },
    { upsert: true },
  );

  const missingNumbers = await orders.find({
    $or: [{ orderNumber: { $exists: false } }, { orderNumber: "" }],
  }).sort({ createdAt: 1, _id: 1 }).project({ _id: 1 }).toArray();

  for (const order of missingNumbers) {
    const now = new Date();
    const counter = await counters.findOneAndUpdate(
      { _id: "order-number" },
      { $inc: { value: 1 }, $setOnInsert: { createdAt: now } },
      { upsert: true, returnDocument: "after" },
    );
    await orders.updateOne(
      {
        _id: order._id,
        $or: [{ orderNumber: { $exists: false } }, { orderNumber: "" }],
      },
      { $set: { orderNumber: formatOrderNumber(counter.value), updatedAt: now } },
    );
  }

  console.log(`Order numbers prepared; ${missingNumbers.length} legacy orders were checked.`);
}

migrateOrderNumbers()
  .catch((error) => {
    console.error("Order-number migration failed:", error.message);
    process.exitCode = 1;
  })
  .finally(closeDatabase);
