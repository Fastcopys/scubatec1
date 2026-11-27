require("dotenv").config();
const bcrypt = require("bcryptjs");
const { z } = require("zod");
const { closeDatabase, connectToDatabase } = require("./db");

const adminSchema = z.object({
  name: z.string().trim().min(1).max(120),
  email: z.string().trim().email().max(254),
  password: z.string().min(12).max(128),
});

async function seedAdmin() {
  const parsed = adminSchema.safeParse({
    name: process.env.ADMIN_NAME,
    email: process.env.ADMIN_EMAIL,
    password: process.env.ADMIN_PASSWORD,
  });
  if (!parsed.success) {
    throw new Error("Set valid ADMIN_NAME, ADMIN_EMAIL, and ADMIN_PASSWORD (at least 12 characters).");
  }

  const db = await connectToDatabase();
  const { name, email, password } = parsed.data;
  const normalizedEmail = email.toLowerCase();
  const now = new Date();
  const passwordHash = await bcrypt.hash(password, 12);
  const result = await db.collection("users").updateOne(
    { email: normalizedEmail },
    {
      $set: { name, email: normalizedEmail, passwordHash, role: "admin", active: true, updatedAt: now },
      $setOnInsert: { createdAt: now },
    },
    { upsert: true },
  );
  const identifier = result.upsertedId ? result.upsertedId.toString() : "existing account";
  console.log(`Administrator ready: ${normalizedEmail} (${identifier}).`);
}

seedAdmin()
  .catch((error) => {
    console.error("Administrator seeding failed:", error.message);
    process.exitCode = 1;
  })
  .finally(closeDatabase);
