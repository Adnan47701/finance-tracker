// index.js (final)
require("dotenv").config();
const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const { PrismaClient } = require("@prisma/client");

const app = express();
const prisma = new PrismaClient();

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "dev-secret";

app.use(express.json());

/* ---------------------------
   Helpers
   --------------------------- */
function toJSONTransaction(tx) {
  // convert Prisma Decimal -> string for safe JSON
  return {
    id: tx.id,
    type: tx.type,
    amount: tx.amount !== undefined ? tx.amount.toString() : null,
    category: tx.category,
    description: tx.description,
    occurredAt: tx.occurredAt,
    createdAt: tx.createdAt,
    updatedAt: tx.updatedAt,
    userId: tx.userId,
  };
}

function requireFields(obj, fields) {
  for (const f of fields) {
    if (obj[f] === undefined || obj[f] === null || `${obj[f]}`.trim() === "") {
      return f;
    }
  }
  return null;
}

/* ---------------------------
   Health
   --------------------------- */
app.get("/", (req, res) => res.send("Server is running ✅"));

/* ---------------------------
   Auth: Register / Login
   --------------------------- */
app.post("/api/auth/register", async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password)
      return res.status(400).json({ message: "Email and password are required" });

    const exists = await prisma.user.findUnique({ where: { email } });
    if (exists) return res.status(409).json({ message: "Email already registered" });

    const hashed = await bcrypt.hash(password, 10);
    const user = await prisma.user.create({
      data: { email, password: hashed },
      select: { id: true, email: true, createdAt: true, role: true },
    });
    return res.status(201).json(user);
  } catch (err) {
    console.error("REGISTER error:", err);
    return res.status(500).json({ message: "Internal server error" });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password)
      return res.status(400).json({ message: "Email and password are required" });

    const user = await prisma.user.findUnique({ where: { email } });
    if (!user) return res.status(401).json({ message: "Invalid email or password" });

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(401).json({ message: "Invalid email or password" });

    const token = jwt.sign({ userId: user.id, role: user.role }, JWT_SECRET, { expiresIn: "7d" });
    return res.json({ token });
  } catch (err) {
    console.error("LOGIN error:", err);
    return res.status(500).json({ message: "Internal server error" });
  }
});

/* ---------------------------
   Auth middleware
   --------------------------- */
function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).json({ message: "Missing token" });

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload; // { userId, role, iat, exp }
    next();
  } catch (e) {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
}

function requireRole(role) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ message: "Missing token" });
    if (req.user.role !== role) return res.status(403).json({ message: "Forbidden" });
    next();
  };
}

/* ---------------------------
   Current user
   --------------------------- */
app.get("/api/me", auth, async (req, res) => {
  try {
    const me = await prisma.user.findUnique({
      where: { id: req.user.userId },
      select: { id: true, email: true, createdAt: true, role: true },
    });
    res.json(me);
  } catch (err) {
    res.status(500).json({ message: "Internal server error" });
  }
});

/* ---------------------------
   Transactions CRUD (updated)
   --------------------------- */

/**
 * POST /api/transactions
 * Body: { type: "INCOME"|"EXPENSE", amount: number|string, category: string, description?: string, occurredAt?: ISOstring }
 */
app.post("/api/transactions", auth, async (req, res) => {
  try {
    const { type, amount, category, description, occurredAt } = req.body;

    // validation
    const missing = requireFields(req.body, ["type", "amount", "category"]);
    if (missing) return res.status(400).json({ message: `${missing} is required` });

    if (!["INCOME", "EXPENSE"].includes(type)) {
      return res.status(400).json({ message: "type must be INCOME or EXPENSE" });
    }

    // Prisma expects Decimal as string or numeric; pass string for safety
    const amountStr = typeof amount === "string" ? amount : String(amount);

    const tx = await prisma.transaction.create({
      data: {
        type,
        amount: amountStr,
        category,
        description: description || null,
        occurredAt: occurredAt ? new Date(occurredAt) : undefined,
        user: { connect: { id: req.user.userId } },
      },
    });

    return res.status(201).json(toJSONTransaction(tx));
  } catch (err) {
    console.error("Create Transaction error:", err);
    return res.status(500).json({ message: "Internal server error" });
  }
});

/**
 * GET /api/transactions
 * Optional query params: ?type=INCOME|EXPENSE&category=Food&year=2025&month=8
 * Admins: can pass ?userId=2 to fetch other user's transactions
 */
app.get("/api/transactions", auth, async (req, res) => {
  try {
    const q = req.query;
    let where = {};

    // admin may request other user's transactions via ?userId=
    if (req.user.role === "ADMIN" && q.userId) {
      where.userId = Number(q.userId);
    } else {
      where.userId = req.user.userId;
    }

    if (q.type) where.type = q.type;
    if (q.category) where.category = q.category;

    if (q.year || q.month) {
      const year = q.year ? Number(q.year) : null;
      const month = q.month ? Number(q.month) : null;
      if (year && month) {
        // start & end for the month
        const start = new Date(Date.UTC(year, month - 1, 1, 0, 0, 0));
        const end = new Date(Date.UTC(year, month, 1, 0, 0, 0));
        where.occurredAt = { gte: start, lt: end };
      } else if (year) {
        const start = new Date(Date.UTC(year, 0, 1, 0, 0, 0));
        const end = new Date(Date.UTC(year + 1, 0, 1, 0, 0, 0));
        where.occurredAt = { gte: start, lt: end };
      }
    }

    const transactions = await prisma.transaction.findMany({
      where,
      orderBy: { occurredAt: "desc" },
    });

    return res.json(transactions.map(toJSONTransaction));
  } catch (err) {
    console.error("List Transactions error:", err);
    return res.status(500).json({ message: "Internal server error" });
  }
});

/**
 * PUT /api/transactions/:id
 * Body: { amount?, category?, description?, type?, occurredAt? }
 */
app.put("/api/transactions/:id", auth, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (Number.isNaN(id)) return res.status(400).json({ message: "Invalid id" });

    // ensure transaction belongs to user (or admin)
    const tx = await prisma.transaction.findUnique({ where: { id } });
    if (!tx) return res.status(404).json({ message: "Transaction not found" });

    if (req.user.role !== "ADMIN" && tx.userId !== req.user.userId) {
      return res.status(403).json({ message: "Forbidden" });
    }

    const data = {};
    if (req.body.amount !== undefined) data.amount = String(req.body.amount);
    if (req.body.category !== undefined) data.category = req.body.category;
    if (req.body.description !== undefined) data.description = req.body.description;
    if (req.body.type !== undefined) {
      if (!["INCOME", "EXPENSE"].includes(req.body.type))
        return res.status(400).json({ message: "type must be INCOME or EXPENSE" });
      data.type = req.body.type;
    }
    if (req.body.occurredAt !== undefined) data.occurredAt = new Date(req.body.occurredAt);

    const updated = await prisma.transaction.update({
      where: { id },
      data,
    });

    return res.json(toJSONTransaction(updated));
  } catch (err) {
    console.error("Update Transaction error:", err);
    return res.status(500).json({ message: "Internal server error" });
  }
});

/**
 * DELETE /api/transactions/:id
 */
app.delete("/api/transactions/:id", auth, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (Number.isNaN(id)) return res.status(400).json({ message: "Invalid id" });

    const tx = await prisma.transaction.findUnique({ where: { id } });
    if (!tx) return res.status(404).json({ message: "Transaction not found" });

    if (req.user.role !== "ADMIN" && tx.userId !== req.user.userId) {
      return res.status(403).json({ message: "Forbidden" });
    }

    await prisma.transaction.delete({ where: { id } });
    return res.json({ message: "Transaction deleted" });
  } catch (err) {
    console.error("Delete Transaction error:", err);
    return res.status(500).json({ message: "Internal server error" });
  }
});

/* ---------------------------
   Reports / Summaries
   --------------------------- */

/**
 * GET /api/transactions/summary/top-categories
 * returns top 3 categories by total amount for the user (or ?userId= for admin)
 */
app.get("/api/transactions/summary/top-categories", auth, async (req, res) => {
  try {
    const userId = req.user.role === "ADMIN" && req.query.userId ? Number(req.query.userId) : req.user.userId;

    const groups = await prisma.transaction.groupBy({
      by: ["category"],
      where: { userId },
      _sum: { amount: true },
      orderBy: { _sum: { amount: "desc" } },
      take: 3,
    });

    // convert Decimal to string
    const result = groups.map(g => ({ category: g.category, total: g._sum.amount ? g._sum.amount.toString() : "0" }));
    res.json(result);
  } catch (err) {
    console.error("Top categories error:", err);
    res.status(500).json({ message: "Internal server error" });
  }
});

/**
 * GET /api/transactions/summary/monthly-savings?year=2025
 * returns array of 12 months with income, expense and saving for that month
 */
app.get("/api/transactions/summary/monthly-savings", auth, async (req, res) => {
  try {
    const year = req.query.year ? Number(req.query.year) : new Date().getFullYear();
    const userId = req.user.userId;

    // fetch all transactions for the year
    const start = new Date(Date.UTC(year, 0, 1));
    const end = new Date(Date.UTC(year + 1, 0, 1));

    const all = await prisma.transaction.findMany({
      where: { userId, occurredAt: { gte: start, lt: end } },
    });

    // aggregate per month
    const months = Array.from({ length: 12 }, (_, i) => ({ month: i + 1, income: 0, expense: 0 }));
    all.forEach(t => {
      const d = new Date(t.occurredAt);
      const m = d.getUTCMonth(); // 0-11
      const amt = Number(t.amount.toString());
      if (t.type === "INCOME") months[m].income += amt;
      else months[m].expense += amt;
    });

    const result = months.map(m => ({ month: m.month, income: m.income.toFixed(2), expense: m.expense.toFixed(2), saving: (m.income - m.expense).toFixed(2) }));
    res.json({ year, months: result });
  } catch (err) {
    console.error("Monthly savings error:", err);
    res.status(500).json({ message: "Internal server error" });
  }
});

/**
 * GET /api/transactions/summary/yearly-trend?years=3
 * returns totals per year for last N years
 */
app.get("/api/transactions/summary/yearly-trend", auth, async (req, res) => {
  try {
    const years = req.query.years ? Number(req.query.years) : 3;
    const userId = req.user.userId;
    const currentYear = new Date().getUTCFullYear();
    const startYear = currentYear - (years - 1);

    // fetch transactions from startYear to end of currentYear
    const start = new Date(Date.UTC(startYear, 0, 1));
    const end = new Date(Date.UTC(currentYear + 1, 0, 1));

    const all = await prisma.transaction.findMany({
      where: { userId, occurredAt: { gte: start, lt: end } },
    });

    const map = {};
    for (let y = startYear; y <= currentYear; y++) map[y] = { income: 0, expense: 0 };

    all.forEach(t => {
      const y = new Date(t.occurredAt).getUTCFullYear();
      const amt = Number(t.amount.toString());
      if (t.type === "INCOME") map[y].income += amt;
      else map[y].expense += amt;
    });

    const result = Object.keys(map).map(y => ({ year: Number(y), income: map[y].income.toFixed(2), expense: map[y].expense.toFixed(2), saving: (map[y].income - map[y].expense).toFixed(2) }));
    res.json(result);
  } catch (err) {
    console.error("Yearly trend error:", err);
    res.status(500).json({ message: "Internal server error" });
  }
});

/* ---------------------------
   Graceful shutdown
   --------------------------- */
process.on("SIGINT", async () => {
  await prisma.$disconnect();
  process.exit(0);
});
process.on("SIGTERM", async () => {
  await prisma.$disconnect();
  process.exit(0);
});

app.listen(PORT, () => {
  console.log(`🚀 Server running on http://localhost:${PORT}`);
});
