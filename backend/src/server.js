require("dotenv").config();
const bcrypt = require("bcryptjs");
const cookieParser = require("cookie-parser");
const cors = require("cors");
const express = require("express");
const { rateLimit } = require("express-rate-limit");
const fs = require("node:fs/promises");
const helmet = require("helmet");
const multer = require("multer");
const { ObjectId } = require("mongodb");
const path = require("node:path");
const { randomUUID } = require("node:crypto");
const { z } = require("zod");
const { clearSessionCookie, requireAdmin, requireUser, setSessionCookie } = require("./auth");
const { buildProductVariants } = require("./catalog");
const { closeDatabase, connectToDatabase } = require("./db");
const { assertOrderStatusTransition, buildInvoiceRecord, combineOrderItems, createOrderLine, formatInvoiceNumber, formatOrderNumber, invoiceHasSRIAuthorization } = require("./domain");
const { detectImageFormat } = require("./image");
const { validate } = require("./validation");

if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  throw new Error("JWT_SECRET must be set to a random value of at least 32 characters.");
}

const app = express();
const port = Number(process.env.PORT || 4000);
const host = process.env.API_HOST || "0.0.0.0";
const trustProxyHops = Number(process.env.TRUST_PROXY || 0);
if (!Number.isInteger(trustProxyHops) || trustProxyHops < 0) {
  throw new Error("TRUST_PROXY must be a non-negative integer.");
}
app.set("trust proxy", trustProxyHops);
const frontendOrigins = new Set(
  (process.env.FRONTEND_URL || "http://localhost:3000,http://192.168.100.246:3000")
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean),
);
const router = express.Router();
const uploadDirectory = path.resolve(process.env.UPLOAD_DIR || path.join(__dirname, "..", "uploads"));
const imageUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024, files: 1 },
  fileFilter(_req, file, callback) {
    if (["image/jpeg", "image/png", "image/webp", "image/gif"].includes(file.mimetype)) {
      return callback(null, true);
    }
    const error = new Error("Usa una imagen JPG, PNG, WebP o GIF.");
    error.status = 400;
    return callback(error);
  },
});

app.disable("x-powered-by");
app.use(helmet());
app.use(cors({
  origin(origin, callback) {
    if (!origin || !frontendOrigins.has(origin)) return callback(null, false);
    return callback(null, origin);
  },
  credentials: true,
}));
app.use(express.json({ limit: "1mb" }));
app.use(cookieParser());
app.use((req, res, next) => {
  if (req.method !== "GET" && req.method !== "HEAD" && req.method !== "OPTIONS") {
    const origin = req.get("origin");
    if (origin && !frontendOrigins.has(origin)) {
      return res.status(403).json({ error: "Origen de solicitud no permitido." });
    }
  }
  return next();
});
app.use("/uploads", (req, res, next) => {
  res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
  return next();
}, express.static(uploadDirectory, {
  dotfiles: "deny",
  fallthrough: false,
  index: false,
}));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Demasiados intentos. Prueba de nuevo en unos minutos." },
});

const emailSchema = z.string().trim().email().max(254);
const passwordSchema = z.string().min(10).max(128);
const credentialsSchema = z.object({
  email: emailSchema,
  password: passwordSchema,
});
const registerSchema = credentialsSchema.extend({
  name: z.string().trim().min(1).max(120),
});
const imageUrlSchema = z.string().trim().min(1).max(2048).refine(
  (imageUrl) => !imageUrl || imageUrl.startsWith("/uploads/") || /^https?:\/\//i.test(imageUrl),
  "Imagen no válida.",
);
const categorySchema = z.object({
  name: z.string().trim().min(1).max(100),
});
const productSchema = z.object({
  name: z.string().trim().min(1).max(180),
  description: z.string().max(5000).default(""),
  costPrice: z.coerce.number().finite().min(0).max(999999999),
  price: z.coerce.number().finite().min(0).max(999999999),
  discountPrice: z.union([z.number().finite().min(0).max(999999999), z.null()]).default(null),
  imageUrl: imageUrlSchema,
  categoryId: z.union([z.string().regex(/^[0-9a-f]{24}$/i), z.literal("")]).default(""),
  attributes: z.array(z.object({
    id: z.string().trim().min(1).max(80),
    name: z.string().trim().min(1).max(120),
    options: z.array(z.object({
      id: z.string().trim().min(1).max(80),
      name: z.string().trim().min(1).max(120),
      imageUrl: imageUrlSchema.optional(),
    })).min(1).max(20),
  })).max(5).default([]),
  active: z.boolean().default(true),
}).superRefine((product, context) => {
  if (product.discountPrice !== null && product.discountPrice >= product.price) {
    context.addIssue({ code: "custom", path: ["discountPrice"], message: "El precio con descuento debe ser menor que el precio de la web." });
  }
  const attributeIds = new Set();
  const attributeNames = new Set();
  const optionIds = new Set();
  let variantCount = 1;
  for (const [attributeIndex, attribute] of product.attributes.entries()) {
    const normalizedName = attribute.name.toLowerCase();
    if (attributeIds.has(attribute.id) || attributeNames.has(normalizedName)) {
      context.addIssue({ code: "custom", path: ["attributes", attributeIndex], message: "Los atributos deben tener nombres e identificadores únicos." });
    }
    attributeIds.add(attribute.id);
    attributeNames.add(normalizedName);
    variantCount *= attribute.options.length;
    const optionNames = new Set();
    for (const [optionIndex, option] of attribute.options.entries()) {
      const normalizedOptionName = option.name.toLowerCase();
      if (optionIds.has(option.id) || optionNames.has(normalizedOptionName)) {
        context.addIssue({ code: "custom", path: ["attributes", attributeIndex, "options", optionIndex], message: "Las opciones deben ser únicas." });
      }
      optionIds.add(option.id);
      optionNames.add(normalizedOptionName);
    }
  }
  if (variantCount > 100) {
    context.addIssue({ code: "custom", path: ["attributes"], message: "Un producto puede tener como máximo 100 combinaciones." });
  }
});
const warehouseSchema = z.object({
  name: z.string().trim().min(1).max(120),
  location: z.string().trim().max(300).default(""),
  active: z.boolean().default(true),
});
const inventorySchema = z.object({
  warehouseId: z.string().regex(/^[0-9a-f]{24}$/i),
  productId: z.string().regex(/^[0-9a-f]{24}$/i),
  variantId: z.string().trim().min(1).max(80),
  stock: z.coerce.number().int().min(0).max(10000000),
});
const inventoryTransferSchema = z.object({
  fromWarehouseId: z.string().regex(/^[0-9a-f]{24}$/i),
  toWarehouseId: z.string().regex(/^[0-9a-f]{24}$/i),
  productId: z.string().regex(/^[0-9a-f]{24}$/i),
  variantId: z.string().trim().min(1).max(80),
  quantity: z.coerce.number().int().min(1).max(10000000),
});
const invoiceTemplateSchema = z.object({
  companyName: z.string().trim().min(1).max(150),
  taxId: z.string().trim().max(30).default(""),
  address: z.string().trim().max(300).default(""),
  phone: z.string().trim().max(40).default(""),
  email: z.union([z.literal(""), emailSchema]).default(""),
  logoUrl: z.union([z.literal(""), imageUrlSchema]).default(""),
  numberPrefix: z.string().trim().regex(/^[a-z0-9-]{1,12}$/i).default("SC"),
  footer: z.string().trim().max(1000).default("Gracias por su compra."),
});
const invoiceIssueSchema = z.object({
  items: z.array(z.object({
    itemIndex: z.coerce.number().int().min(0).max(2499),
    warehouseId: z.string().regex(/^[0-9a-f]{24}$/i),
  })).min(1).max(2500),
});
const salesReportQuerySchema = z.object({
  from: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  to: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
});
const salesReportDetailsQuerySchema = salesReportQuerySchema.extend({
  page: z.coerce.number().int().min(1).max(100000).default(1),
});
const shippingSchema = z.object({
  name: z.string().trim().min(1).max(120),
  email: emailSchema,
  phone: z.string().trim().min(6).max(40),
  address: z.string().trim().min(8).max(500),
  items: z.array(z.object({
    productId: z.string().regex(/^[0-9a-f]{24}$/i),
    variantId: z.string().trim().min(1).max(80),
    quantity: z.coerce.number().int().min(1).max(100),
  })).min(1).max(50),
});
const orderStatuses = ["pending", "confirmed", "shipped", "completed", "cancelled"];
const orderStatusSchema = z.object({ status: z.enum(orderStatuses) });
const userCreateSchema = z.object({
  name: z.string().trim().min(1).max(120),
  email: emailSchema,
  password: z.string().min(10).max(128),
  role: z.enum(["customer", "admin"]).default("customer"),
});
const userUpdateSchema = z.object({
  name: z.string().trim().min(1).max(120),
  email: emailSchema,
  role: z.enum(["customer", "admin"]),
  active: z.boolean(),
  password: z.string().min(10).max(128).optional(),
});
const idSchema = z.string().regex(/^[0-9a-f]{24}$/i, "ID no válido.");

function parseId(req) {
  return new ObjectId(validate(idSchema, req.params.id));
}

function asyncRoute(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}

function categoryNameKey(name) {
  return name.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
}

async function resolveCategoryId(db, categoryId) {
  if (!categoryId) return null;
  const id = new ObjectId(categoryId);
  const category = await db.collection("categories").findOne({ _id: id }, { projection: { _id: 1 } });
  if (!category) {
    const error = new Error("La categoría seleccionada no existe.");
    error.status = 400;
    throw error;
  }
  return id;
}

function publicUser(user) {
  return {
    id: user._id.toString(),
    name: user.name,
    email: user.email,
    role: user.role,
    active: user.active,
    createdAt: user.createdAt,
  };
}

function publicCategory(category) {
  return {
    id: category._id.toString(),
    name: category.name,
  };
}

function cleanProduct(product, stockByVariant = new Map(), includeCost = false) {
  const baseVariants = product.variants?.length
    ? product.variants
    : buildProductVariants(product.attributes || [], product.imageUrl || "");
  const variants = baseVariants.map((variant) => ({
      ...variant,
      stock: stockByVariant.get(`${product._id}:${variant.id}`) || 0,
    }));
  const stock = variants.reduce((total, variant) => total + variant.stock, 0);
  const discountPrice = Number.isInteger(product.discountPriceCents)
    && product.discountPriceCents >= 0
    && product.discountPriceCents < product.priceCents
    ? product.discountPriceCents / 100
    : null;
  return {
    id: product._id.toString(),
    name: product.name,
    description: product.description,
    price: product.priceCents / 100,
    discountPrice,
    salePrice: discountPrice === null ? product.priceCents / 100 : discountPrice,
    ...(includeCost ? { costPrice: Number.isInteger(product.costPriceCents) ? product.costPriceCents / 100 : null } : {}),
    stock,
    imageUrl: product.imageUrl || "",
    categoryId: product.categoryId?.toString() || "",
    attributes: product.attributes || [],
    variants,
    active: product.active,
    createdAt: product.createdAt,
  };
}

function cleanOrder(order, includeAdminDetails = false, invoiceLogoFallback = "") {
  return {
    id: order._id.toString(),
    orderNumber: order.orderNumber || "",
    userId: order.userId ? order.userId.toString() : null,
    customerName: order.customerName,
    customerEmail: order.customerEmail,
    customerPhone: order.customerPhone,
    shippingAddress: order.shippingAddress,
    status: order.status,
    items: order.items.map((item) => ({
      productId: item.productId.toString(),
      variantId: item.variantId || "default",
      variantName: item.variantName || "Estándar",
      warehouseId: item.warehouseId ? item.warehouseId.toString() : "",
      warehouseName: item.warehouseName || "",
      name: item.name,
      imageUrl: item.imageUrl,
      quantity: item.quantity,
      unitPrice: item.unitPriceCents / 100,
      subtotal: item.subtotalCents / 100,
    })),
    total: order.totalCents / 100,
    invoice: order.invoice ? cleanInvoice(order.invoice, invoiceLogoFallback) : null,
    ...(includeAdminDetails ? {
      invoiceStatus: order.invoiceStatus || "",
      invoiceError: order.invoiceError || "",
      inventoryRestored: order.inventoryRestored,
    } : {}),
    createdAt: order.createdAt,
  };
}

function cleanInvoice(invoice, logoFallback = "") {
  return {
    number: invoice.number,
    orderNumber: invoice.orderNumber || "",
    status: invoice.status || "issued",
    issuedAt: invoice.issuedAt,
    voidedAt: invoice.voidedAt || null,
    voidedByName: invoice.voidedBy?.name || "",
    sriAuthorizationNumber: invoice.sriAuthorizationNumber || "",
    sri: invoice.sri ? {
      status: invoice.sri.status || "",
      authorizationNumber: invoice.sri.authorizationNumber || "",
    } : null,
    customerName: invoice.customerName,
    customerEmail: invoice.customerEmail,
    customerPhone: invoice.customerPhone,
    shippingAddress: invoice.shippingAddress,
    issuedByName: invoice.issuedBy?.name || "",
    template: {
      ...(invoice.template || {}),
      logoUrl: invoice.template?.logoUrl || logoFallback,
    },
    items: invoice.items.map((item) => ({
      productId: item.productId.toString(),
      variantId: item.variantId,
      variantName: item.variantName,
      warehouseId: item.warehouseId.toString(),
      warehouseName: item.warehouseName,
      name: item.name,
      quantity: item.quantity,
      unitPrice: item.unitPriceCents / 100,
      subtotal: item.subtotalCents / 100,
    })),
    total: invoice.totalCents / 100,
  };
}

const defaultInvoiceTemplate = {
  companyName: "SCUBATEC",
  taxId: "",
  address: "",
  phone: "",
  email: "",
  logoUrl: "",
  numberPrefix: "SC",
  footer: "Gracias por su compra.",
};

function cleanInvoiceTemplate(template) {
  const savedPrefix = template.numberPrefix || defaultInvoiceTemplate.numberPrefix;
  return {
    companyName: template.companyName || defaultInvoiceTemplate.companyName,
    taxId: template.taxId || "",
    address: template.address || "",
    phone: template.phone || "",
    email: template.email || "",
    logoUrl: template.logoUrl || "",
    numberPrefix: savedPrefix === "SCU" ? "SC" : savedPrefix,
    footer: template.footer || defaultInvoiceTemplate.footer,
  };
}

async function currentInvoiceLogo(db) {
  const template = await db.collection("settings").findOne(
    { _id: "invoiceTemplate" },
    { projection: { logoUrl: 1 } },
  );
  return template?.logoUrl || "";
}

function cleanInventoryTransfer(transfer) {
  return {
    id: transfer._id.toString(),
    fromWarehouseName: transfer.fromWarehouseName,
    toWarehouseName: transfer.toWarehouseName,
    productName: transfer.productName,
    variantName: transfer.variantName,
    quantity: transfer.quantity,
    status: transfer.status,
    errorMessage: transfer.errorMessage || "",
    createdByName: transfer.createdByName,
    createdAt: transfer.createdAt,
  };
}

function salesReportRange(query) {
  const { from, to } = validate(salesReportQuerySchema, query);
  const [fromYear, fromMonth, fromDay] = from.split("-").map(Number);
  const [toYear, toMonth, toDay] = to.split("-").map(Number);
  const validFrom = new Date(Date.UTC(fromYear, fromMonth - 1, fromDay));
  const validTo = new Date(Date.UTC(toYear, toMonth - 1, toDay));
  if (
    validFrom.getUTCFullYear() !== fromYear
    || validFrom.getUTCMonth() !== fromMonth - 1
    || validFrom.getUTCDate() !== fromDay
    || validTo.getUTCFullYear() !== toYear
    || validTo.getUTCMonth() !== toMonth - 1
    || validTo.getUTCDate() !== toDay
  ) {
    const error = new Error("El rango debe contener fechas válidas.");
    error.status = 400;
    throw error;
  }
  const fromDate = new Date(`${from}T00:00:00.000-05:00`);
  const toExclusive = new Date(`${to}T00:00:00.000-05:00`);
  toExclusive.setUTCDate(toExclusive.getUTCDate() + 1);
  if (fromDate >= toExclusive) {
    const error = new Error("La fecha inicial debe ser anterior o igual a la fecha final.");
    error.status = 400;
    throw error;
  }
  return { from, to, fromDate, toExclusive };
}

function salesReportDetailsStages({ fromDate, toExclusive }) {
  const costIsKnown = { $isNumber: "$invoice.items.unitCostCents" };
  const itemCostCents = { $multiply: ["$invoice.items.unitCostCents", "$invoice.items.quantity"] };
  return [
    { $match: {
      "invoice.issuedAt": { $gte: fromDate, $lt: toExclusive },
      "invoice.status": { $ne: "voided" },
    } },
    { $unwind: "$invoice.items" },
    { $project: {
      _id: 0,
      number: "$invoice.number",
      issuedAt: "$invoice.issuedAt",
      customerName: "$invoice.customerName",
      customerEmail: "$invoice.customerEmail",
      customerPhone: "$invoice.customerPhone",
      shippingAddress: "$invoice.shippingAddress",
      productName: "$invoice.items.name",
      variantName: "$invoice.items.variantName",
      quantity: "$invoice.items.quantity",
      warehouseName: "$invoice.items.warehouseName",
      unitPriceCents: "$invoice.items.unitPriceCents",
      unitCostCents: "$invoice.items.unitCostCents",
      revenueCents: "$invoice.items.subtotalCents",
      costCents: { $cond: [costIsKnown, itemCostCents, null] },
      profitCents: { $cond: [costIsKnown, { $subtract: ["$invoice.items.subtotalCents", itemCostCents] }, null] },
    } },
  ];
}

function csvCell(value) {
  let text = value === null || value === undefined ? "" : String(value);
  if (typeof value === "string" && /^[\s]*[=+\-@]/.test(value)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

function waitForResponseDrain(response) {
  return new Promise((resolve, reject) => {
    const cleanup = () => {
      response.off("drain", onDrain);
      response.off("close", onClose);
      response.off("error", onError);
    };
    const onDrain = () => { cleanup(); resolve(); };
    const onClose = () => { cleanup(); resolve(); };
    const onError = (error) => { cleanup(); reject(error); };
    response.once("drain", onDrain);
    response.once("close", onClose);
    response.once("error", onError);
  });
}

async function productsWithInventory(db, products, includeCost = false) {
  if (!products.length) return [];
  const activeWarehouses = await db.collection("warehouses")
    .find({ active: true }, { projection: { _id: 1 } })
    .toArray();
  const warehouseIds = activeWarehouses.map((warehouse) => warehouse._id);
  const totals = warehouseIds.length
    ? await db.collection("inventory").aggregate([
      { $match: { productId: { $in: products.map((product) => product._id) }, warehouseId: { $in: warehouseIds } } },
      { $group: { _id: { productId: "$productId", variantId: "$variantId" }, stock: { $sum: "$stock" } } },
    ]).toArray()
    : [];
  const stockByVariant = new Map(totals.map(({ _id, stock }) => [`${_id.productId}:${_id.variantId}`, stock]));
  return products.map((product) => cleanProduct(product, stockByVariant, includeCost));
}

async function reserveVariantInventory(inventory, productId, variantId, quantity, warehouseIds, reservations) {
  const allocations = [];
  let remaining = quantity;
  while (remaining > 0) {
    const candidates = await inventory.find({
      productId,
      variantId,
      warehouseId: { $in: warehouseIds },
      stock: { $gt: 0 },
    }).sort({ stock: -1, _id: 1 }).limit(50).toArray();
    if (!candidates.length) break;
    let reservedThisPass = false;
    for (const candidate of candidates) {
      const reservedQuantity = Math.min(remaining, candidate.stock);
      const updated = await inventory.findOneAndUpdate(
        { _id: candidate._id, stock: { $gte: reservedQuantity } },
        { $inc: { stock: -reservedQuantity }, $set: { updatedAt: new Date() } },
        { returnDocument: "after" },
      );
      if (!updated) continue;
      const allocation = { ...updated, quantity: reservedQuantity };
      allocations.push(allocation);
      reservations.push(allocation);
      remaining -= reservedQuantity;
      reservedThisPass = true;
      if (remaining === 0) break;
    }
    if (!reservedThisPass) break;
  }
  if (remaining > 0) {
    const error = new Error("No hay existencias suficientes para una de las variantes seleccionadas.");
    error.status = 409;
    throw error;
  }
  return allocations;
}

function cleanUser(user) {
  return {
    id: user._id.toString(),
    name: user.name,
    email: user.email,
    role: user.role,
    active: user.active,
    createdAt: user.createdAt,
  };
}

async function releaseOrderInventory(db, order) {
  if (order.inventoryRestored) return;
  const orders = db.collection("orders");
  if (order._id) {
    const claimed = await orders.updateOne(
      { _id: order._id, inventoryRestored: { $ne: true } },
      { $set: { inventoryRestored: true } },
    );
    if (!claimed.modifiedCount) return;
  }
  try {
    if (order.items.length) {
      const restored = await db.collection("inventory").bulkWrite(order.items.map((item) => ({
        updateOne: {
          filter: {
            productId: item.productId,
            variantId: item.variantId || "default",
            warehouseId: item.warehouseId,
          },
          update: {
            $inc: { stock: item.quantity },
            $set: { updatedAt: new Date() },
          },
        },
      })));
      if (restored.matchedCount !== order.items.length) {
        throw new Error("No todas las existencias del pedido pudieron restaurarse.");
      }
    }
  } catch (error) {
    if (order._id) {
      await orders.updateOne(
        { _id: order._id, inventoryRestored: true },
        { $set: { inventoryRestored: false } },
      );
    }
    throw error;
  }
}

async function rollbackInvoiceInventory(inventory, changes) {
  const failures = [];
  for (const change of changes.reverse()) {
    try {
      const filter = {
        warehouseId: change.warehouseId,
        productId: change.productId,
        variantId: change.variantId,
        ...(change.kind === "release" ? { stock: { $gte: change.quantity } } : {}),
      };
      const delta = change.kind === "release" ? -change.quantity : change.quantity;
      const result = await inventory.updateOne(
        filter,
        { $inc: { stock: delta }, $set: { updatedAt: new Date() } },
      );
      if (!result.matchedCount) failures.push(change);
    } catch (error) {
      console.error("Could not rollback invoice inventory change:", error);
      failures.push(change);
    }
  }
  return failures;
}

router.get("/health", asyncRoute(async (_req, res) => {
  const db = await connectToDatabase();
  await db.command({ ping: 1 });
  res.json({ status: "ok", database: db.databaseName });
}));

router.post("/auth/register", authLimiter, asyncRoute(async (req, res) => {
  const body = validate(registerSchema, req.body);
  const db = await connectToDatabase();
  const now = new Date();
  const user = {
    name: body.name,
    email: body.email.toLowerCase(),
    passwordHash: await bcrypt.hash(body.password, 12),
    role: "customer",
    active: true,
    createdAt: now,
    updatedAt: now,
  };
  try {
    const result = await db.collection("users").insertOne(user);
    user._id = result.insertedId;
  } catch (error) {
    if (error.code === 11000) return res.status(409).json({ error: "Ya existe una cuenta con ese correo." });
    throw error;
  }
  setSessionCookie(res, user);
  return res.status(201).json({ user: publicUser(user) });
}));

router.post("/auth/login", authLimiter, asyncRoute(async (req, res) => {
  const body = validate(credentialsSchema, req.body);
  const db = await connectToDatabase();
  const user = await db.collection("users").findOne({ email: body.email.toLowerCase() });
  if (!user || !user.active || !(await bcrypt.compare(body.password, user.passwordHash))) {
    return res.status(401).json({ error: "Correo o contraseña incorrectos." });
  }
  setSessionCookie(res, user);
  return res.json({ user: publicUser(user) });
}));

router.post("/auth/logout", (_req, res) => {
  clearSessionCookie(res);
  res.status(204).end();
});

router.get("/auth/me", requireUser, (req, res) => res.json({ user: publicUser(req.user) }));

router.get("/categories", asyncRoute(async (_req, res) => {
  const db = await connectToDatabase();
  const categories = await db.collection("categories").find().sort({ name: 1 }).toArray();
  return res.json({ categories: categories.map(publicCategory) });
}));

router.get("/products", asyncRoute(async (_req, res) => {
  const db = await connectToDatabase();
  const products = await db.collection("products")
    .find({ active: true })
    .sort({ createdAt: -1, _id: -1 })
    .toArray();
  res.json({ products: await productsWithInventory(db, products) });
}));

router.get("/products/:id", asyncRoute(async (req, res) => {
  const db = await connectToDatabase();
  const product = await db.collection("products").findOne({ _id: parseId(req), active: true });
  if (!product) return res.status(404).json({ error: "Producto no encontrado." });
  return res.json({ product: (await productsWithInventory(db, [product]))[0] });
}));

router.post("/orders", requireUser, asyncRoute(async (req, res) => {
  const body = validate(shippingSchema, req.body);
  const quantities = combineOrderItems(body.items);
  const db = await connectToDatabase();
  const products = db.collection("products");
  const inventory = db.collection("inventory");
  const activeWarehouses = await db.collection("warehouses").find({ active: true }).toArray();
  const activeWarehouseIds = activeWarehouses.map((warehouse) => warehouse._id);
  if (!activeWarehouseIds.length) {
    return res.status(409).json({ error: "No hay almacenes activos para preparar pedidos." });
  }
  const reservations = [];
  const items = [];
  let totalCents = 0;
  try {
    for (const { productId, variantId, quantity } of quantities) {
      const id = new ObjectId(productId);
      const product = await products.findOne({ _id: id, active: true, "variants.id": variantId });
      if (!product) {
        const error = new Error("Uno de los productos o variantes ya no está disponible.");
        error.status = 409;
        throw error;
      }
      const variant = product.variants.find((candidate) => candidate.id === variantId);
      const allocations = await reserveVariantInventory(
        inventory,
        id,
        variantId,
        quantity,
        activeWarehouseIds,
        reservations,
      );
      for (const allocation of allocations) {
        const warehouse = activeWarehouses.find((candidate) => candidate._id.equals(allocation.warehouseId));
        if (!warehouse) {
          const error = new Error("Uno de los almacenes seleccionados ya no está disponible.");
          error.status = 409;
          throw error;
        }
        const item = createOrderLine(product, variant, warehouse, allocation.quantity);
        items.push(item);
        totalCents += item.subtotalCents;
      }
    }

    const now = new Date();
    const orderCounter = await db.collection("counters").findOneAndUpdate(
      { _id: "order-number" },
      { $inc: { value: 1 }, $setOnInsert: { createdAt: now } },
      { upsert: true, returnDocument: "after" },
    );
    const order = {
      orderNumber: formatOrderNumber(orderCounter.value),
      userId: new ObjectId(req.user.id),
      customerName: body.name,
      customerEmail: body.email.toLowerCase(),
      customerPhone: body.phone,
      shippingAddress: body.address,
      status: "pending",
      items,
      totalCents,
      inventoryRestored: false,
      createdAt: now,
      updatedAt: now,
    };
    const result = await db.collection("orders").insertOne(order);
    order._id = result.insertedId;
    return res.status(201).json({ order: cleanOrder(order) });
  } catch (error) {
    if (reservations.length) {
      try {
        const rollback = await inventory.bulkWrite(reservations.map(({ productId, variantId, warehouseId, quantity }) => ({
          updateOne: {
            filter: { productId, variantId, warehouseId },
            update: { $inc: { stock: quantity }, $set: { updatedAt: new Date() } },
          },
        })));
        if (rollback.matchedCount !== reservations.length) {
          throw new Error("No todas las existencias reservadas pudieron restaurarse.");
        }
      } catch (rollbackError) {
        console.error("Could not restore reserved inventory after a failed order:", rollbackError);
        const inventoryError = new Error("No se pudo completar el pedido y el inventario requiere revisión.");
        inventoryError.status = 500;
        throw inventoryError;
      }
    }
    throw error;
  }
}));

router.get("/orders/mine", requireUser, asyncRoute(async (req, res) => {
  const db = await connectToDatabase();
  const orders = await db.collection("orders")
    .find({ userId: new ObjectId(req.user.id) })
    .sort({ createdAt: -1 })
    .toArray();
  const logoFallback = await currentInvoiceLogo(db);
  res.json({ orders: orders.map((order) => cleanOrder(order, false, logoFallback)) });
}));

router.use("/admin", requireUser, requireAdmin);

router.get("/admin/invoice-template", asyncRoute(async (_req, res) => {
  const db = await connectToDatabase();
  const template = await db.collection("settings").findOne({ _id: "invoiceTemplate" });
  res.json({ template: cleanInvoiceTemplate(template || defaultInvoiceTemplate) });
}));

router.put("/admin/invoice-template", asyncRoute(async (req, res) => {
  const body = validate(invoiceTemplateSchema, req.body);
  const db = await connectToDatabase();
  const now = new Date();
  await db.collection("settings").updateOne(
    { _id: "invoiceTemplate" },
    { $set: { ...body, updatedAt: now }, $setOnInsert: { createdAt: now } },
    { upsert: true },
  );
  return res.json({ template: cleanInvoiceTemplate(body) });
}));

router.get("/admin/categories", asyncRoute(async (_req, res) => {
  const db = await connectToDatabase();
  const categories = await db.collection("categories").find().sort({ name: 1 }).toArray();
  return res.json({ categories: categories.map(publicCategory) });
}));

router.post("/admin/categories", asyncRoute(async (req, res) => {
  const body = validate(categorySchema, req.body);
  const db = await connectToDatabase();
  const categories = db.collection("categories");
  const nameKey = categoryNameKey(body.name);
  if (await categories.findOne({ nameKey })) {
    return res.status(409).json({ error: "Ya existe una categoría con ese nombre." });
  }
  const now = new Date();
  const category = { name: body.name, nameKey, createdAt: now, updatedAt: now };
  const result = await categories.insertOne(category);
  category._id = result.insertedId;
  return res.status(201).json({ category: publicCategory(category) });
}));

router.put("/admin/categories/:id", asyncRoute(async (req, res) => {
  const body = validate(categorySchema, req.body);
  const db = await connectToDatabase();
  const id = parseId(req);
  const categories = db.collection("categories");
  const nameKey = categoryNameKey(body.name);
  if (await categories.findOne({ nameKey, _id: { $ne: id } })) {
    return res.status(409).json({ error: "Ya existe una categoría con ese nombre." });
  }
  const category = await categories.findOneAndUpdate(
    { _id: id },
    { $set: { name: body.name, nameKey, updatedAt: new Date() } },
    { returnDocument: "after" },
  );
  if (!category) return res.status(404).json({ error: "Categoría no encontrada." });
  return res.json({ category: publicCategory(category) });
}));

router.delete("/admin/categories/:id", asyncRoute(async (req, res) => {
  const db = await connectToDatabase();
  const id = parseId(req);
  if (await db.collection("products").findOne({ categoryId: id }, { projection: { _id: 1 } })) {
    return res.status(409).json({ error: "Reasigna los productos de esta categoría antes de eliminarla." });
  }
  const result = await db.collection("categories").deleteOne({ _id: id });
  if (!result.deletedCount) return res.status(404).json({ error: "Categoría no encontrada." });
  return res.status(204).end();
}));

router.post("/admin/uploads/images", imageUpload.single("image"), asyncRoute(async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "Selecciona una imagen para subir." });
  const format = detectImageFormat(req.file.buffer);
  if (!format || format.mimeType !== req.file.mimetype) {
    return res.status(400).json({ error: "El archivo no es una imagen JPG, PNG, WebP o GIF válida." });
  }
  await fs.mkdir(uploadDirectory, { recursive: true });
  const filename = `${randomUUID()}.${format.extension}`;
  await fs.writeFile(path.join(uploadDirectory, filename), req.file.buffer, { flag: "wx" });
  return res.status(201).json({ imageUrl: `/uploads/${filename}` });
}));

router.get("/admin/products", asyncRoute(async (_req, res) => {
  const db = await connectToDatabase();
  const products = await db.collection("products").find().sort({ createdAt: -1, _id: -1 }).toArray();
  res.json({ products: await productsWithInventory(db, products, true) });
}));

router.post("/admin/products", asyncRoute(async (req, res) => {
  const body = validate(productSchema, req.body);
  const db = await connectToDatabase();
  const now = new Date();
  const categoryId = await resolveCategoryId(db, body.categoryId);
  const variants = buildProductVariants(body.attributes, body.imageUrl);
  const product = {
    name: body.name,
    description: body.description,
    costPriceCents: Math.round(body.costPrice * 100),
    priceCents: Math.round(body.price * 100),
    discountPriceCents: body.discountPrice === null ? null : Math.round(body.discountPrice * 100),
    imageUrl: body.imageUrl,
    categoryId,
    attributes: body.attributes,
    variants,
    active: body.active,
    createdAt: now,
    updatedAt: now,
  };
  const result = await db.collection("products").insertOne(product);
  product._id = result.insertedId;
  return res.status(201).json({ product: (await productsWithInventory(db, [product], true))[0] });
}));

router.put("/admin/products/:id", asyncRoute(async (req, res) => {
  const body = validate(productSchema, req.body);
  const db = await connectToDatabase();
  const id = parseId(req);
  const categoryId = await resolveCategoryId(db, body.categoryId);
  const variants = buildProductVariants(body.attributes, body.imageUrl);
  const current = await db.collection("products").findOne({ _id: id });
  if (!current) return res.status(404).json({ error: "Producto no encontrado." });
  const variantIds = variants.map((variant) => variant.id);
  const removedVariantIds = (current.variants || [])
    .map((variant) => variant.id)
    .filter((variantId) => !variantIds.includes(variantId));
  if (removedVariantIds.length) {
    const stock = await db.collection("inventory").findOne({
      productId: id,
      variantId: { $in: removedVariantIds },
      stock: { $gt: 0 },
    });
    const pendingOrder = await db.collection("orders").findOne({
      items: { $elemMatch: { productId: id, variantId: { $in: removedVariantIds } } },
      status: { $ne: "cancelled" },
    });
    if (stock || pendingOrder) {
      return res.status(409).json({ error: "No puedes eliminar variantes con existencias o pedidos activos; ajusta el inventario primero." });
    }
    await db.collection("inventory").deleteMany({ productId: id, variantId: { $in: removedVariantIds } });
  }
  const product = await db.collection("products").findOneAndUpdate(
    { _id: id },
    {
      $set: {
        name: body.name,
        description: body.description,
        costPriceCents: Math.round(body.costPrice * 100),
        priceCents: Math.round(body.price * 100),
        discountPriceCents: body.discountPrice === null ? null : Math.round(body.discountPrice * 100),
        imageUrl: body.imageUrl,
        categoryId,
        attributes: body.attributes,
        variants,
        active: body.active,
        updatedAt: new Date(),
      },
      $unset: { stock: "" },
    },
    { returnDocument: "after" },
  );
  if (!product) return res.status(404).json({ error: "Producto no encontrado." });
  return res.json({ product: (await productsWithInventory(db, [product], true))[0] });
}));

router.delete("/admin/products/:id", asyncRoute(async (req, res) => {
  const db = await connectToDatabase();
  const id = parseId(req);
  const stock = await db.collection("inventory").findOne({ productId: id, stock: { $gt: 0 } });
  const activeOrder = await db.collection("orders").findOne({
    "items.productId": id,
    status: { $ne: "cancelled" },
  });
  if (stock || activeOrder) {
    return res.status(409).json({ error: "No puedes eliminar un producto con existencias o pedidos activos; ajusta el inventario primero." });
  }
  const result = await db.collection("products").deleteOne({ _id: id });
  if (!result.deletedCount) return res.status(404).json({ error: "Producto no encontrado." });
  await db.collection("inventory").deleteMany({ productId: id });
  return res.status(204).end();
}));

router.get("/admin/warehouses", asyncRoute(async (_req, res) => {
  const db = await connectToDatabase();
  const warehouses = await db.collection("warehouses").find().sort({ name: 1 }).toArray();
  res.json({ warehouses: warehouses.map((warehouse) => ({
    id: warehouse._id.toString(),
    name: warehouse.name,
    location: warehouse.location,
    active: warehouse.active,
  })) });
}));

router.post("/admin/warehouses", asyncRoute(async (req, res) => {
  const body = validate(warehouseSchema, req.body);
  const db = await connectToDatabase();
  const now = new Date();
  const warehouse = { ...body, createdAt: now, updatedAt: now };
  try {
    const result = await db.collection("warehouses").insertOne(warehouse);
    warehouse._id = result.insertedId;
  } catch (error) {
    if (error.code === 11000) return res.status(409).json({ error: "Ya existe un almacén con ese nombre." });
    throw error;
  }
  return res.status(201).json({ warehouse: {
    id: warehouse._id.toString(),
    name: warehouse.name,
    location: warehouse.location,
    active: warehouse.active,
  } });
}));

router.put("/admin/warehouses/:id", asyncRoute(async (req, res) => {
  const body = validate(warehouseSchema, req.body);
  const db = await connectToDatabase();
  const id = parseId(req);
  if (!body.active) {
    const stock = await db.collection("inventory").findOne({ warehouseId: id, stock: { $gt: 0 } });
    const activeOrder = await db.collection("orders").findOne({
      "items.warehouseId": id,
      status: { $ne: "cancelled" },
    });
    if (stock || activeOrder) {
      return res.status(409).json({ error: "Transfiere las existencias y termina los pedidos activos antes de desactivar este almacén." });
    }
  }
  let warehouse;
  try {
    warehouse = await db.collection("warehouses").findOneAndUpdate(
      { _id: id },
      { $set: { ...body, updatedAt: new Date() } },
      { returnDocument: "after" },
    );
  } catch (error) {
    if (error.code === 11000) return res.status(409).json({ error: "Ya existe un almacén con ese nombre." });
    throw error;
  }
  if (!warehouse) return res.status(404).json({ error: "Almacén no encontrado." });
  return res.json({ warehouse: {
    id: warehouse._id.toString(),
    name: warehouse.name,
    location: warehouse.location,
    active: warehouse.active,
  } });
}));

router.delete("/admin/warehouses/:id", asyncRoute(async (req, res) => {
  const db = await connectToDatabase();
  const id = parseId(req);
  const stock = await db.collection("inventory").findOne({ warehouseId: id, stock: { $gt: 0 } });
  const linkedOrder = await db.collection("orders").findOne({ "items.warehouseId": id });
  if (stock || linkedOrder) {
    return res.status(409).json({ error: "No puedes eliminar un almacén con existencias o pedidos asociados; puedes desactivarlo si está vacío." });
  }
  await db.collection("inventory").deleteMany({ warehouseId: id });
  const result = await db.collection("warehouses").deleteOne({ _id: id });
  if (!result.deletedCount) return res.status(404).json({ error: "Almacén no encontrado." });
  return res.status(204).end();
}));

router.get("/admin/inventory", asyncRoute(async (_req, res) => {
  const db = await connectToDatabase();
  const [inventory, products, warehouses] = await Promise.all([
    db.collection("inventory").find().sort({ updatedAt: -1 }).toArray(),
    db.collection("products").find({}, { projection: { name: 1, variants: 1 } }).toArray(),
    db.collection("warehouses").find({}, { projection: { name: 1, active: 1 } }).toArray(),
  ]);
  const productById = new Map(products.map((product) => [product._id.toString(), product]));
  const warehouseById = new Map(warehouses.map((warehouse) => [warehouse._id.toString(), warehouse]));
  res.json({ inventory: inventory.map((entry) => {
    const product = productById.get(entry.productId.toString());
    const variant = product?.variants?.find((candidate) => candidate.id === entry.variantId);
    const warehouse = warehouseById.get(entry.warehouseId.toString());
    return {
      warehouseId: entry.warehouseId.toString(),
      warehouseName: warehouse?.name || "Almacén eliminado",
      warehouseActive: Boolean(warehouse?.active),
      productId: entry.productId.toString(),
      productName: product?.name || "Producto eliminado",
      variantId: entry.variantId,
      variantName: variant?.name || "Variante eliminada",
      stock: entry.stock,
    };
  }) });
}));

router.put("/admin/inventory", asyncRoute(async (req, res) => {
  const body = validate(inventorySchema, req.body);
  const db = await connectToDatabase();
  const warehouseId = new ObjectId(body.warehouseId);
  const productId = new ObjectId(body.productId);
  const [warehouse, product] = await Promise.all([
    db.collection("warehouses").findOne({ _id: warehouseId, active: true }),
    db.collection("products").findOne({ _id: productId, "variants.id": body.variantId }),
  ]);
  if (!warehouse) return res.status(404).json({ error: "Almacén activo no encontrado." });
  if (!product) return res.status(404).json({ error: "Producto o variante no encontrados." });
  const now = new Date();
  await db.collection("inventory").updateOne(
    { warehouseId, productId, variantId: body.variantId },
    {
      $set: { stock: body.stock, updatedAt: now },
      $setOnInsert: { warehouseId, productId, variantId: body.variantId, createdAt: now },
    },
    { upsert: true },
  );
  return res.json({ ok: true });
}));

router.get("/admin/inventory-transfers", asyncRoute(async (_req, res) => {
  const db = await connectToDatabase();
  const transfers = await db.collection("inventoryTransfers")
    .find()
    .sort({ createdAt: -1 })
    .limit(100)
    .toArray();
  res.json({ transfers: transfers.map(cleanInventoryTransfer) });
}));

router.post("/admin/inventory-transfers", asyncRoute(async (req, res) => {
  const body = validate(inventoryTransferSchema, req.body);
  const fromWarehouseId = new ObjectId(body.fromWarehouseId);
  const toWarehouseId = new ObjectId(body.toWarehouseId);
  if (fromWarehouseId.equals(toWarehouseId)) {
    return res.status(400).json({ error: "El almacén de origen y destino deben ser distintos." });
  }

  const db = await connectToDatabase();
  const [fromWarehouse, toWarehouse, product] = await Promise.all([
    db.collection("warehouses").findOne({ _id: fromWarehouseId }),
    db.collection("warehouses").findOne({ _id: toWarehouseId }),
    db.collection("products").findOne({ _id: new ObjectId(body.productId) }),
  ]);
  if (!fromWarehouse || !toWarehouse) {
    return res.status(404).json({ error: "No se encontró uno de los almacenes." });
  }
  if (!fromWarehouse.active || !toWarehouse.active) {
    return res.status(409).json({ error: "Ambos almacenes deben estar activos." });
  }
  const variant = product?.variants?.find((candidate) => candidate.id === body.variantId);
  if (!product || !variant) {
    return res.status(404).json({ error: "Producto o variante no encontrados." });
  }

  const now = new Date();
  const inventory = db.collection("inventory");
  const transferCollection = db.collection("inventoryTransfers");
  const transfer = {
    fromWarehouseId,
    fromWarehouseName: fromWarehouse.name,
    toWarehouseId,
    toWarehouseName: toWarehouse.name,
    productId: product._id,
    productName: product.name,
    variantId: body.variantId,
    variantName: variant.name,
    quantity: body.quantity,
    status: "processing",
    errorMessage: "",
    createdBy: req.user._id,
    createdByName: req.user.name,
    createdAt: now,
    updatedAt: now,
  };
  const { insertedId } = await transferCollection.insertOne(transfer);
  transfer._id = insertedId;

  const sourceInventory = await inventory.findOneAndUpdate(
    {
      warehouseId: fromWarehouseId,
      productId: product._id,
      variantId: body.variantId,
      stock: { $gte: body.quantity },
    },
    { $inc: { stock: -body.quantity }, $set: { updatedAt: now } },
    { returnDocument: "after" },
  );
  if (!sourceInventory) {
    await transferCollection.updateOne(
      { _id: insertedId, status: "processing" },
      { $set: { status: "failed", errorMessage: "No hay existencias suficientes en el almacén de origen.", updatedAt: new Date() } },
    );
    return res.status(409).json({ error: "No hay existencias suficientes en el almacén de origen." });
  }

  try {
    await inventory.updateOne(
      { warehouseId: toWarehouseId, productId: product._id, variantId: body.variantId },
      {
        $inc: { stock: body.quantity },
        $set: { updatedAt: new Date() },
        $setOnInsert: { warehouseId: toWarehouseId, productId: product._id, variantId: body.variantId, createdAt: now },
      },
      { upsert: true },
    );
  } catch (error) {
    const rollback = await inventory.updateOne(
      { _id: sourceInventory._id },
      { $inc: { stock: body.quantity }, $set: { updatedAt: new Date() } },
    );
    const status = rollback.matchedCount ? "failed" : "needs_review";
    await transferCollection.updateOne(
      { _id: insertedId, status: "processing" },
      {
        $set: {
          status,
          errorMessage: rollback.matchedCount
            ? "No se pudo actualizar el destino; las existencias de origen fueron restauradas."
            : "No se pudo confirmar la restauración del almacén de origen. Revisa las existencias.",
          updatedAt: new Date(),
        },
      },
    );
    if (!rollback.matchedCount) {
      return res.status(500).json({ error: "Transferencia incompleta. Revisa las existencias de ambos almacenes." });
    }
    throw error;
  }

  const completed = await transferCollection.updateOne(
    { _id: insertedId, status: "processing" },
    { $set: { status: "completed", updatedAt: new Date() } },
  );
  if (!completed.modifiedCount) {
    return res.status(500).json({ error: "Existencias actualizadas, pero el historial quedó pendiente. Revisa la transferencia antes de repetirla." });
  }
  transfer.status = "completed";
  return res.status(201).json({ transfer: cleanInventoryTransfer(transfer) });
}));

router.get("/admin/reports/sales", asyncRoute(async (req, res) => {
  const range = salesReportRange(req.query);
  const db = await connectToDatabase();
  const [report] = await db.collection("orders").aggregate([
    { $match: {
      "invoice.issuedAt": { $gte: range.fromDate, $lt: range.toExclusive },
      "invoice.status": { $ne: "voided" },
    } },
    { $addFields: {
      reportItemUnits: { $sum: "$invoice.items.quantity" },
      reportCostCents: { $sum: { $map: {
        input: "$invoice.items",
        as: "item",
        in: { $cond: [
          { $isNumber: "$$item.unitCostCents" },
          { $multiply: ["$$item.unitCostCents", "$$item.quantity"] },
          0,
        ] },
      } } },
      reportMissingCostUnits: { $sum: { $map: {
        input: "$invoice.items",
        as: "item",
        in: { $cond: [{ $isNumber: "$$item.unitCostCents" }, 0, "$$item.quantity"] },
      } } },
    } },
    { $facet: {
      summary: [
        { $group: {
          _id: null,
          invoices: { $sum: 1 },
          revenueCents: { $sum: "$invoice.totalCents" },
          costCents: { $sum: "$reportCostCents" },
          missingCostUnits: { $sum: "$reportMissingCostUnits" },
          itemUnits: { $sum: "$reportItemUnits" },
        } },
      ],
      daily: [
        { $group: {
          _id: { $dateToString: { format: "%Y-%m-%d", date: "$invoice.issuedAt", timezone: "America/Guayaquil" } },
          invoices: { $sum: 1 },
          revenueCents: { $sum: "$invoice.totalCents" },
          costCents: { $sum: "$reportCostCents" },
          missingCostUnits: { $sum: "$reportMissingCostUnits" },
        } },
        { $sort: { _id: 1 } },
      ],
      products: [
        { $unwind: "$invoice.items" },
        { $group: {
          _id: { productId: "$invoice.items.productId", variantId: "$invoice.items.variantId" },
          name: { $first: "$invoice.items.name" },
          variantName: { $first: "$invoice.items.variantName" },
          quantity: { $sum: "$invoice.items.quantity" },
          revenueCents: { $sum: "$invoice.items.subtotalCents" },
          costCents: { $sum: { $cond: [
            { $isNumber: "$invoice.items.unitCostCents" },
            { $multiply: ["$invoice.items.unitCostCents", "$invoice.items.quantity"] },
            0,
          ] } },
          missingCostUnits: { $sum: { $cond: [
            { $isNumber: "$invoice.items.unitCostCents" },
            0,
            "$invoice.items.quantity",
          ] } },
        } },
        { $sort: { revenueCents: -1, quantity: -1 } },
        { $limit: 20 },
        { $project: {
          _id: 0,
          productId: { $toString: "$_id.productId" },
          name: 1,
          variantName: 1,
          quantity: 1,
          revenue: { $divide: ["$revenueCents", 100] },
          cost: { $divide: ["$costCents", 100] },
          profit: { $cond: [
            { $eq: ["$missingCostUnits", 0] },
            { $divide: [{ $subtract: ["$revenueCents", "$costCents"] }, 100] },
            null,
          ] },
          missingCostUnits: 1,
        } },
      ],
      warehouses: [
        { $unwind: "$invoice.items" },
        { $group: {
          _id: "$invoice.items.warehouseName",
          quantity: { $sum: "$invoice.items.quantity" },
          revenueCents: { $sum: "$invoice.items.subtotalCents" },
          costCents: { $sum: { $cond: [
            { $isNumber: "$invoice.items.unitCostCents" },
            { $multiply: ["$invoice.items.unitCostCents", "$invoice.items.quantity"] },
            0,
          ] } },
          missingCostUnits: { $sum: { $cond: [
            { $isNumber: "$invoice.items.unitCostCents" },
            0,
            "$invoice.items.quantity",
          ] } },
        } },
        { $sort: { revenueCents: -1 } },
        { $project: {
          _id: 0,
          name: "$_id",
          quantity: 1,
          revenue: { $divide: ["$revenueCents", 100] },
          cost: { $divide: ["$costCents", 100] },
          profit: { $cond: [
            { $eq: ["$missingCostUnits", 0] },
            { $divide: [{ $subtract: ["$revenueCents", "$costCents"] }, 100] },
            null,
          ] },
          missingCostUnits: 1,
        } },
      ],
      invoices: [
        { $sort: { "invoice.issuedAt": -1 } },
        { $limit: 100 },
        { $project: {
          _id: 0,
          id: { $toString: "$_id" },
          number: "$invoice.number",
          issuedAt: "$invoice.issuedAt",
          customerName: "$invoice.customerName",
          total: { $divide: ["$invoice.totalCents", 100] },
        } },
      ],
    } },
  ]).toArray();
  const summary = report?.summary?.[0] || { invoices: 0, revenueCents: 0, costCents: 0, missingCostUnits: 0, itemUnits: 0 };
  const revenue = summary.revenueCents / 100;
  res.json({
    summary: {
      invoices: summary.invoices,
      revenue,
      cost: summary.missingCostUnits ? null : summary.costCents / 100,
      profit: summary.missingCostUnits ? null : (summary.revenueCents - summary.costCents) / 100,
      missingCostUnits: summary.missingCostUnits,
      itemUnits: summary.itemUnits,
      averageInvoice: summary.invoices ? revenue / summary.invoices : 0,
    },
    daily: (report?.daily || []).map((entry) => ({
      date: entry._id,
      invoices: entry.invoices,
      revenue: entry.revenueCents / 100,
      cost: entry.missingCostUnits ? null : entry.costCents / 100,
      profit: entry.missingCostUnits ? null : (entry.revenueCents - entry.costCents) / 100,
      missingCostUnits: entry.missingCostUnits,
    })),
    products: report?.products || [],
    warehouses: report?.warehouses || [],
    invoices: report?.invoices || [],
  });
}));

router.get("/admin/reports/sales/details", asyncRoute(async (req, res) => {
  const { page, ...rangeInput } = validate(salesReportDetailsQuerySchema, req.query);
  const range = salesReportRange(rangeInput);
  const skip = (page - 1) * 100;
  const [result] = await (await connectToDatabase()).collection("orders").aggregate([
    ...salesReportDetailsStages(range),
    { $facet: {
      rows: [
        { $sort: { issuedAt: -1, number: 1, productName: 1 } },
        { $skip: skip },
        { $limit: 100 },
      ],
      count: [{ $count: "total" }],
    } },
  ]).toArray();
  const total = result?.count?.[0]?.total || 0;
  res.json({
    page,
    pageSize: 100,
    total,
    pages: Math.ceil(total / 100),
    details: (result?.rows || []).map((item) => ({
      ...item,
      unitPrice: item.unitPriceCents / 100,
      unitCost: item.unitCostCents === null || item.unitCostCents === undefined ? null : item.unitCostCents / 100,
      revenue: item.revenueCents / 100,
      cost: item.costCents === null ? null : item.costCents / 100,
      profit: item.profitCents === null ? null : item.profitCents / 100,
    })),
  });
}));

router.get("/admin/reports/sales.csv", asyncRoute(async (req, res) => {
  const range = salesReportRange(req.query);
  const db = await connectToDatabase();
  const cursor = db.collection("orders").aggregate([
    ...salesReportDetailsStages(range),
    { $sort: { issuedAt: -1, number: 1, productName: 1 } },
  ]);
  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="ventas-${range.from}-${range.to}.csv"`);
  res.write("\uFEFF");
  const headers = [
    "Factura", "Fecha", "Cliente", "Correo", "Teléfono", "Dirección",
    "Producto", "Variante", "Unidades", "Almacén de salida",
    "Precio de venta unitario", "Costo unitario", "Ventas", "Costo total", "Ganancia bruta",
  ];
  res.write(`${headers.map(csvCell).join(";")}\r\n`);
  try {
    for await (const item of cursor) {
      const row = [
        item.number,
        new Date(item.issuedAt).toLocaleString("es-EC", { timeZone: "America/Guayaquil" }),
        item.customerName,
        item.customerEmail,
        item.customerPhone,
        item.shippingAddress,
        item.productName,
        item.variantName,
        item.quantity,
        item.warehouseName,
        item.unitPriceCents / 100,
        item.unitCostCents === null || item.unitCostCents === undefined ? "" : item.unitCostCents / 100,
        item.revenueCents / 100,
        item.costCents === null ? "" : item.costCents / 100,
        item.profitCents === null ? "" : item.profitCents / 100,
      ];
      if (!res.write(`${row.map(csvCell).join(";")}\r\n`) && !res.destroyed) {
        await waitForResponseDrain(res);
      }
      if (res.destroyed) return;
    }
    res.end();
  } catch (error) {
    console.error("Sales report export failed:", error);
    if (res.headersSent) return res.destroy(error);
    throw error;
  }
}));

router.get("/admin/orders", asyncRoute(async (_req, res) => {
  const db = await connectToDatabase();
  const orders = await db.collection("orders").find().sort({ createdAt: -1 }).toArray();
  const logoFallback = await currentInvoiceLogo(db);
  res.json({ orders: orders.map((order) => cleanOrder(order, true, logoFallback)) });
}));

router.post("/admin/orders/:id/invoice", asyncRoute(async (req, res) => {
  const body = validate(invoiceIssueSchema, req.body);
  const db = await connectToDatabase();
  const orders = db.collection("orders");
  const orderId = parseId(req);
  const order = await orders.findOne({ _id: orderId });
  if (!order) return res.status(404).json({ error: "Pedido no encontrado." });
  if (order.invoice) return res.status(409).json({ error: "Este pedido ya tiene una factura emitida." });
  if (order.status === "cancelled") return res.status(409).json({ error: "No se puede facturar un pedido cancelado." });
  if (body.items.length !== order.items.length) {
    return res.status(400).json({ error: "Selecciona un almacén para cada producto del pedido." });
  }

  const selections = new Map();
  for (const selection of body.items) {
    if (selection.itemIndex >= order.items.length || selections.has(selection.itemIndex)) {
      return res.status(400).json({ error: "La selección de almacenes no coincide con los productos del pedido." });
    }
    selections.set(selection.itemIndex, new ObjectId(selection.warehouseId));
  }
  const warehouseIds = [...new Set([...selections.values()].map((warehouseId) => warehouseId.toString()))]
    .map((warehouseId) => new ObjectId(warehouseId));
  const warehouses = await db.collection("warehouses")
    .find({ _id: { $in: warehouseIds }, active: true })
    .toArray();
  const warehouseById = new Map(warehouses.map((warehouse) => [warehouse._id.toString(), warehouse]));
  if (warehouseById.size !== warehouseIds.length) {
    return res.status(409).json({ error: "Selecciona almacenes activos para todos los productos." });
  }

  const now = new Date();
  const claimed = await orders.findOneAndUpdate(
    {
      _id: orderId,
      invoice: { $exists: false },
      status: { $ne: "cancelled" },
      invoiceStatus: { $in: [null, "failed"] },
    },
    { $set: { invoiceStatus: "processing", invoiceError: "", invoiceProcessingAt: now, updatedAt: now } },
    { returnDocument: "after" },
  );
  if (!claimed) {
    return res.status(409).json({ error: "El pedido ya se está facturando, tiene una factura o requiere revisión." });
  }

  const inventory = db.collection("inventory");
  const inventoryChanges = [];
  let inventoryMutationUncertain = false;
  let invoiceWriteUncertain = false;
  try {
    const updatedItems = [];
    const productIds = [...new Map(claimed.items.map((item) => [item.productId.toString(), item.productId])).values()];
    const costProducts = await db.collection("products")
      .find({ _id: { $in: productIds } }, { projection: { costPriceCents: 1 } })
      .toArray();
    const costByProduct = new Map(costProducts.map((product) => [product._id.toString(), product.costPriceCents]));
    for (const [itemIndex, item] of claimed.items.entries()) {
      const targetWarehouse = warehouseById.get(selections.get(itemIndex).toString());
      if (!item.warehouseId) {
        const error = new Error("El pedido no tiene un almacén de origen válido. Revisa las existencias.");
        error.status = 409;
        throw error;
      }
      const sourceWarehouseId = item.warehouseId;
      if (!sourceWarehouseId.equals(targetWarehouse._id)) {
        inventoryMutationUncertain = true;
        const targetReservation = await inventory.findOneAndUpdate(
          {
            warehouseId: targetWarehouse._id,
            productId: item.productId,
            variantId: item.variantId || "default",
            stock: { $gte: item.quantity },
          },
          { $inc: { stock: -item.quantity }, $set: { updatedAt: new Date() } },
          { returnDocument: "after" },
        );
        inventoryMutationUncertain = false;
        if (!targetReservation) {
          const error = new Error(`No hay existencias suficientes de "${item.name}" en ${targetWarehouse.name}.`);
          error.status = 409;
          throw error;
        }
        inventoryChanges.push({
          kind: "reserve",
          warehouseId: targetWarehouse._id,
          productId: item.productId,
          variantId: item.variantId || "default",
          quantity: item.quantity,
        });

        inventoryMutationUncertain = true;
        const sourceRelease = await inventory.updateOne(
          { warehouseId: sourceWarehouseId, productId: item.productId, variantId: item.variantId || "default" },
          { $inc: { stock: item.quantity }, $set: { updatedAt: new Date() } },
        );
        inventoryMutationUncertain = false;
        if (!sourceRelease.matchedCount) {
          const error = new Error("No se pudo liberar la reserva del almacén de origen.");
          error.status = 409;
          throw error;
        }
        inventoryChanges.push({
          kind: "release",
          warehouseId: sourceWarehouseId,
          productId: item.productId,
          variantId: item.variantId || "default",
          quantity: item.quantity,
        });
      }
      const costPriceCents = costByProduct.get(item.productId.toString());
      updatedItems.push({
        ...item,
        warehouseId: targetWarehouse._id,
        warehouseName: targetWarehouse.name,
        unitCostCents: Number.isInteger(costPriceCents) ? costPriceCents : null,
      });
    }

    const settings = await db.collection("settings").findOne({ _id: "invoiceTemplate" });
    const template = cleanInvoiceTemplate(settings || defaultInvoiceTemplate);
    const issuedAt = new Date();
    const year = new Intl.DateTimeFormat("en", { timeZone: "America/Guayaquil", year: "numeric" }).format(issuedAt);
    const counter = await db.collection("counters").findOneAndUpdate(
      { _id: `invoice-${year}` },
      { $inc: { value: 1 }, $setOnInsert: { createdAt: issuedAt } },
      { upsert: true, returnDocument: "after" },
    );
    const invoice = buildInvoiceRecord(
      claimed,
      updatedItems,
      template,
      formatInvoiceNumber(template.numberPrefix, year, counter.value),
      issuedAt,
      { userId: req.user._id, name: req.user.name },
    );
    invoiceWriteUncertain = true;
    const updatedOrder = await orders.findOneAndUpdate(
      { _id: orderId, invoiceStatus: "processing", invoice: { $exists: false } },
      {
        $set: { items: updatedItems, invoice, updatedAt: issuedAt },
        $unset: { invoiceStatus: "", invoiceError: "", invoiceProcessingAt: "" },
      },
      { returnDocument: "after" },
    );
    invoiceWriteUncertain = false;
    if (!updatedOrder) {
      const error = new Error("No se pudo guardar la factura en el pedido.");
      error.status = 409;
      throw error;
    }
    return res.status(201).json({ order: cleanOrder(updatedOrder, true) });
  } catch (error) {
    const uncertain = inventoryMutationUncertain || invoiceWriteUncertain;
    const rollbackFailures = uncertain ? [] : await rollbackInvoiceInventory(inventory, inventoryChanges);
    const requiresReview = uncertain || rollbackFailures.length > 0;
    const status = requiresReview ? "needs_review" : "failed";
    await orders.updateOne(
      { _id: orderId, invoiceStatus: "processing" },
      {
        $set: {
          invoiceStatus: status,
          invoiceError: requiresReview
            ? "No se pudo confirmar la operación con certeza. Revisa manualmente el pedido y los almacenes."
            : error.message,
          updatedAt: new Date(),
        },
        $unset: { invoiceProcessingAt: "" },
      },
    );
    if (requiresReview) {
      if (uncertain) console.error("Invoice operation outcome is uncertain; manual review is required:", error);
      if (rollbackFailures.length) console.error("Invoice inventory requires manual review:", rollbackFailures);
      return res.status(500).json({ error: "No se pudo confirmar la factura. Revisa el pedido y las existencias antes de volver a intentarlo." });
    }
    if (error.status && error.status < 500) {
      return res.status(error.status).json({ error: error.message });
    }
    throw error;
  }
}));

router.patch("/admin/orders/:id", asyncRoute(async (req, res) => {
  const { status } = validate(orderStatusSchema, req.body);
  const db = await connectToDatabase();
  const orders = db.collection("orders");
  const id = parseId(req);
  const current = await orders.findOne({ _id: id });
  if (!current) return res.status(404).json({ error: "Pedido no encontrado." });
  if (current.invoiceStatus === "processing" || current.invoiceStatus === "needs_review") {
    return res.status(409).json({ error: "El pedido está en proceso de facturación o requiere revisión." });
  }
  if (status === "cancelled" && invoiceHasSRIAuthorization(current.invoice)) {
    return res.status(409).json({ error: "No se puede anular una factura autorizada por el SRI sin emitir una nota de crédito." });
  }
  try {
    assertOrderStatusTransition(current.status, status);
  } catch (error) {
    return res.status(error.status).json({ error: error.message });
  }

  if (current.status !== "cancelled" && status === "cancelled") {
    const now = new Date();
    const update = { status, updatedAt: now };
    if (current.invoice) {
      update["invoice.status"] = "voided";
      update["invoice.voidedAt"] = now;
      update["invoice.voidedBy"] = { userId: req.user._id, name: req.user.name };
    }
    const result = await orders.updateOne(
      { _id: id, status: current.status, invoiceStatus: { $ne: "processing" } },
      { $set: update },
    );
    if (!result.modifiedCount) return res.status(409).json({ error: "El pedido cambió; vuelve a cargarlo." });
    await releaseOrderInventory(db, current);
    current.status = "cancelled";
    if (current.invoice) {
      current.invoice.status = "voided";
      current.invoice.voidedAt = now;
      current.invoice.voidedBy = { userId: req.user._id, name: req.user.name };
    }
    current.inventoryRestored = true;
    return res.json({ order: cleanOrder(current, true) });
  }

  if (current.status === "cancelled") {
    await releaseOrderInventory(db, current);
    return res.json({ order: cleanOrder(await orders.findOne({ _id: id }), true) });
  }
  const result = await orders.findOneAndUpdate(
    { _id: id, status: current.status, invoiceStatus: { $ne: "processing" } },
    { $set: { status, updatedAt: new Date() } },
    { returnDocument: "after" },
  );
  if (!result) return res.status(409).json({ error: "El pedido cambió; vuelve a cargarlo." });
  return res.json({ order: cleanOrder(result, true) });
}));

router.delete("/admin/orders/:id", asyncRoute(async (req, res) => {
  const db = await connectToDatabase();
  const id = parseId(req);
  const orders = db.collection("orders");
  const order = await orders.findOne({ _id: id });
  if (!order) return res.status(404).json({ error: "Pedido no encontrado." });
  if (order.invoice) return res.status(409).json({ error: "No se puede eliminar un pedido facturado." });
  if (order.invoiceStatus === "processing" || order.invoiceStatus === "needs_review") {
    return res.status(409).json({ error: "El pedido está en proceso de facturación o requiere revisión." });
  }
  if (order.status !== "cancelled") {
    const cancelled = await orders.updateOne(
      { _id: id, status: order.status, invoiceStatus: { $nin: ["processing", "needs_review"] } },
      { $set: { status: "cancelled", updatedAt: new Date() } },
    );
    if (!cancelled.modifiedCount) return res.status(409).json({ error: "El pedido cambió; vuelve a cargarlo." });
    order.status = "cancelled";
  }
  await releaseOrderInventory(db, order);
  const result = await orders.deleteOne({ _id: id, status: "cancelled", inventoryRestored: true });
  if (!result.deletedCount) return res.status(409).json({ error: "No se pudo eliminar el pedido; vuelve a cargarlo." });
  return res.status(204).end();
}));

router.get("/admin/users", asyncRoute(async (_req, res) => {
  const db = await connectToDatabase();
  const users = await db.collection("users").find({}, { projection: { passwordHash: 0 } }).sort({ createdAt: -1 }).toArray();
  res.json({ users: users.map(cleanUser) });
}));

router.post("/admin/users", asyncRoute(async (req, res) => {
  const body = validate(userCreateSchema, req.body);
  const db = await connectToDatabase();
  const now = new Date();
  const user = {
    name: body.name,
    email: body.email.toLowerCase(),
    passwordHash: await bcrypt.hash(body.password, 12),
    role: body.role,
    active: true,
    createdAt: now,
    updatedAt: now,
  };
  try {
    const result = await db.collection("users").insertOne(user);
    user._id = result.insertedId;
  } catch (error) {
    if (error.code === 11000) return res.status(409).json({ error: "Ya existe una cuenta con ese correo." });
    throw error;
  }
  return res.status(201).json({ user: cleanUser(user) });
}));

router.put("/admin/users/:id", asyncRoute(async (req, res) => {
  const body = validate(userUpdateSchema, req.body);
  const db = await connectToDatabase();
  const users = db.collection("users");
  const id = parseId(req);
  if (req.user.id === id.toString() && (body.role !== "admin" || !body.active)) {
    return res.status(409).json({ error: "No puedes desactivar ni quitar el rol de tu propia cuenta." });
  }
  const current = await users.findOne({ _id: id });
  if (!current) return res.status(404).json({ error: "Usuario no encontrado." });
  if (current.role === "admin" && current.active && (body.role !== "admin" || !body.active)) {
    const activeAdmins = await users.countDocuments({ role: "admin", active: true });
    if (activeAdmins <= 1) {
      return res.status(409).json({ error: "Debe existir al menos un administrador activo." });
    }
  }
  const update = {
    name: body.name,
    email: body.email.toLowerCase(),
    role: body.role,
    active: body.active,
    updatedAt: new Date(),
  };
  if (body.password) update.passwordHash = await bcrypt.hash(body.password, 12);
  try {
    const result = await users.findOneAndUpdate(
      { _id: id },
      { $set: update },
      { returnDocument: "after", projection: { passwordHash: 0 } },
    );
    if (!result) return res.status(404).json({ error: "Usuario no encontrado." });
    return res.json({ user: cleanUser(result) });
  } catch (error) {
    if (error.code === 11000) return res.status(409).json({ error: "Ya existe una cuenta con ese correo." });
    throw error;
  }
}));

router.delete("/admin/users/:id", asyncRoute(async (req, res) => {
  const db = await connectToDatabase();
  const id = parseId(req);
  if (req.user.id === id.toString()) {
    return res.status(409).json({ error: "No puedes eliminar tu propia cuenta." });
  }
  const users = db.collection("users");
  const current = await users.findOne({ _id: id });
  if (!current) return res.status(404).json({ error: "Usuario no encontrado." });
  if (current.role === "admin" && current.active) {
    const activeAdmins = await users.countDocuments({ role: "admin", active: true });
    if (activeAdmins <= 1) {
      return res.status(409).json({ error: "Debe existir al menos un administrador activo." });
    }
  }
  await db.collection("orders").updateMany({ userId: id }, { $set: { userId: null } });
  const result = await users.deleteOne({ _id: id });
  if (!result.deletedCount) return res.status(404).json({ error: "Usuario no encontrado." });
  return res.status(204).end();
}));

router.get("/admin/stats", asyncRoute(async (_req, res) => {
  const db = await connectToDatabase();
  const logoFallback = await currentInvoiceLogo(db);
  const activeWarehouses = await db.collection("warehouses")
    .find({ active: true }, { projection: { _id: 1 } })
    .toArray();
  const [productCount, inventoryStats, customerCount, orderStats, recentOrders] = await Promise.all([
    db.collection("products").countDocuments(),
    db.collection("inventory").aggregate([
      { $match: { warehouseId: { $in: activeWarehouses.map((warehouse) => warehouse._id) } } },
      { $group: { _id: null, stock: { $sum: "$stock" } } },
    ]).next(),
    db.collection("users").countDocuments({ role: "customer" }),
    db.collection("orders").aggregate([{
      $group: {
        _id: null,
        count: { $sum: 1 },
        pending: { $sum: { $cond: [{ $eq: ["$status", "pending"] }, 1, 0] } },
        orderValueCents: { $sum: { $cond: [{ $ne: ["$status", "cancelled"] }, "$totalCents", 0] } },
      },
    }]).next(),
    db.collection("orders").find().sort({ createdAt: -1 }).limit(5).toArray(),
  ]);
  res.json({
    stats: {
      products: productCount,
      stock: inventoryStats ? inventoryStats.stock : 0,
      users: customerCount,
      orders: orderStats ? orderStats.count : 0,
      pendingOrders: orderStats ? orderStats.pending : 0,
      orderValue: orderStats ? orderStats.orderValueCents / 100 : 0,
      recentOrders: recentOrders.map((order) => cleanOrder(order, true, logoFallback)),
    },
  });
}));

app.use("/api", router);
app.use((req, res) => res.status(404).json({ error: "Recurso no encontrado." }));
app.use((error, _req, res, _next) => {
  if (error instanceof multer.MulterError) {
    const status = error.code === "LIMIT_FILE_SIZE" ? 413 : 400;
    return res.status(status).json({
      error: status === 413 ? "La imagen supera el límite de 5 MB." : "No se pudo procesar la imagen.",
    });
  }
  if (error.status && error.status < 500) {
    return res.status(error.status).json({ error: error.message });
  }
  console.error(error);
  return res.status(500).json({ error: "Error interno del servidor." });
});

let server;

async function start() {
  await connectToDatabase();
  server = app.listen(port, host, () => {
    console.log(`SCUBATEC API connected to MongoDB and listening on ${host}:${port}.`);
  });
}

async function shutdown() {
  if (server) await new Promise((resolve) => server.close(resolve));
  await closeDatabase();
}

start().catch((error) => {
  console.error("API startup failed:", error.message);
  process.exitCode = 1;
});

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
