const { ObjectId } = require("mongodb");
const jwt = require("jsonwebtoken");
const { connectToDatabase } = require("./db");

const COOKIE_NAME = "scubatec_session";
const SESSION_SECONDS = 60 * 60 * 24 * 7;

function cookieOptions() {
  return {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: SESSION_SECONDS * 1000,
    path: "/",
  };
}

function setSessionCookie(res, user) {
  const token = jwt.sign(
    { sub: user._id.toString() },
    process.env.JWT_SECRET,
    { expiresIn: SESSION_SECONDS, issuer: "scubatec-api" },
  );
  res.cookie(COOKIE_NAME, token, cookieOptions());
}

function clearSessionCookie(res) {
  res.clearCookie(COOKIE_NAME, { ...cookieOptions(), maxAge: undefined });
}

async function requireUser(req, res, next) {
  try {
    const token = req.cookies[COOKIE_NAME];
    if (!token) return res.status(401).json({ error: "Inicia sesión para continuar." });

    const payload = jwt.verify(token, process.env.JWT_SECRET, { issuer: "scubatec-api" });
    const db = await connectToDatabase();
    const user = await db.collection("users").findOne(
      { _id: new ObjectId(payload.sub) },
      { projection: { passwordHash: 0 } },
    );
    if (!user || !user.active) {
      clearSessionCookie(res);
      return res.status(401).json({ error: "La sesión ya no es válida." });
    }

    req.user = { ...user, id: user._id.toString() };
    return next();
  } catch (error) {
    if (error.name === "JsonWebTokenError" || error.name === "TokenExpiredError") {
      clearSessionCookie(res);
      return res.status(401).json({ error: "La sesión ya no es válida." });
    }
    return next(error);
  }
}

function requireAdmin(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "No tienes permisos para realizar esta acción." });
  }
  return next();
}

module.exports = { COOKIE_NAME, clearSessionCookie, requireAdmin, requireUser, setSessionCookie };
