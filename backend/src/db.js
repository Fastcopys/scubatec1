const { MongoClient } = require("mongodb");

if (!process.env.MONGODB_URI) {
  throw new Error("MONGODB_URI must be set before starting the API.");
}

const client = new MongoClient(process.env.MONGODB_URI);
let databasePromise;

function connectToDatabase() {
  if (!databasePromise) {
    databasePromise = client.connect()
      .then(() => client.db(process.env.MONGODB_DB || "scubatec"))
      .catch((error) => {
        databasePromise = undefined;
        throw error;
      });
  }
  return databasePromise;
}

async function closeDatabase() {
  if (databasePromise) {
    await client.close();
    databasePromise = undefined;
  }
}

module.exports = { closeDatabase, connectToDatabase };
