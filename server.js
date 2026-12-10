

const express = require("express");

const cors = require("cors");

const helmet = require("helmet");

const rateLimit = require("express-rate-limit");

const jwt = require("jsonwebtoken");

const crypto = require("crypto");

const bcrypt = require("bcryptjs");

const { Pool } = require("pg");

const app = express();

const PORT = process.env.PORT || 3000;

const ADMIN_USERNAME = process.env.ADMIN_USERNAME;

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;

const JWT_SECRET = process.env.JWT_SECRET;

const DATABASE_URL = process.env.DATABASE_URL;

const missingVariables = [];

if (!ADMIN_USERNAME) missingVariables.push("ADMIN_USERNAME");

if (!ADMIN_PASSWORD) missingVariables.push("ADMIN_PASSWORD");

if (!JWT_SECRET) missingVariables.push("JWT_SECRET");

if (!DATABASE_URL) missingVariables.push("DATABASE_URL");

if (missingVariables.length > 0) {

  throw new Error(

    "Missing environment variables: " + missingVariables.join(", ")

  );

}

const pool = new Pool({

  connectionString: DATABASE_URL,

  ssl: { rejectUnauthorized: false },

  connectionTimeoutMillis: 10000

});

app.use(cors({

  origin: "https://a8a888666.github.io"

}));

app.use(helmet());

app.use(express.json({ limit: "10kb" }));

app.set("trust proxy", 1);

const authLimiter = rateLimit({

  windowMs: 15 * 60 * 1000,

  limit: 5,

  standardHeaders: "draft-7",

  legacyHeaders: false

});

function safeEqual(a, b) {

  const first = Buffer.from(String(a));

  const second = Buffer.from(String(b));

  return first.length === second.length &&

    crypto.timingSafeEqual(first, second);

}

async function initializeDatabase() {

  await pool.query(`

    CREATE TABLE IF NOT EXISTS users (

      id BIGSERIAL PRIMARY KEY,

      username VARCHAR(32) NOT NULL UNIQUE,

      password_hash TEXT NOT NULL,

      coins BIGINT NOT NULL DEFAULT 0 CHECK (coins >= 0),

      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()

    )

  `);

  console.log("AA International database connected");

}

app.get("/health", async (req, res) => {

  try {

    await pool.query("SELECT 1");

    res.json({

      status: "ok",

      database: "connected"

    });

  } catch (error) {

    res.status(503).json({

      status: "error",

      database: "disconnected"

    });

  }

});

// 管理员登录

app.post("/api/admin/login", authLimiter, (req, res) => {

  const { username, password } = req.body || {};

  if (

    typeof username !== "string" ||

    typeof password !== "string" ||

    !safeEqual(username, ADMIN_USERNAME) ||

    !safeEqual(password, ADMIN_PASSWORD)

  ) {

    return res.status(401).json({

      error: "Invalid username or password"

    });

  }

  const token = jwt.sign(

    { role: "admin", username: ADMIN_USERNAME },

    JWT_SECRET,

    { expiresIn: "2h" }

  );

  res.json({

    message: "Login successful",

    token,

    expiresIn: 7200

  });

});

function requireAdmin(req, res, next) {

  const header = req.headers.authorization || "";

  const token = header.startsWith("Bearer ")

    ? header.slice(7)

    : "";

  try {

    const data = jwt.verify(token, JWT_SECRET);

    if (

      data.role !== "admin" ||

      data.username !== ADMIN_USERNAME

    ) {

      return res.status(403).json({ error: "Forbidden" });

    }

    req.admin = data;

    next();

  } catch {

    return res.status(401).json({ error: "Unauthorized" });

  }

}

app.get("/api/admin/me", requireAdmin, (req, res) => {

  res.json({

    authenticated: true,

    username: req.admin.username

  });

});

// 用户注册

app.post("/api/user/register", authLimiter, async (req, res) => {

  try {

    const { username, password } = req.body || {};

    if (

      typeof username !== "string" ||

      typeof password !== "string"

    ) {

      return res.status(400).json({

        error: "Please enter username and password"

      });

    }

    const cleanUsername = username.trim().toLowerCase();

    if (!/^[a-z0-9_]{4,32}$/.test(cleanUsername)) {

      return res.status(400).json({

        error: "Username must be 4-32 letters, numbers or underscores"

      });

    }

    if (password.length < 8 || password.length > 72) {

      return res.status(400).json({

        error: "Password must be 8-72 characters"

      });

    }

    const passwordHash = await bcrypt.hash(password, 12);

    const result = await pool.query(

      `INSERT INTO users (username, password_hash)

       VALUES ($1, $2)

       RETURNING id, username, coins, created_at`,

      [cleanUsername, passwordHash]

    );

    res.status(201).json({

      message: "Registration successful",

      user: result.rows[0]

    });

  } catch (error) {

    if (error.code === "23505") {

      return res.status(409).json({

        error: "Username already exists"

      });

    }

    console.error("Registration failed:", error.message);

    res.status(500).json({

      error: "Registration failed"

    });

  }

});

// 用户登录

app.post("/api/user/login", authLimiter, async (req, res) => {

  try {

    const { username, password } = req.body || {};

    if (

      typeof username !== "string" ||

      typeof password !== "string"

    ) {

      return res.status(400).json({

        error: "Please enter username and password"

      });

    }

    const cleanUsername = username.trim().toLowerCase();

    const result = await pool.query(

      "SELECT * FROM users WHERE username = $1",

      [cleanUsername]

    );

    if (

      result.rows.length === 0 ||

      !(await bcrypt.compare(password, result.rows[0].password_hash))

    ) {

      return res.status(401).json({

        error: "Invalid username or password"

      });

    }

    const user = result.rows[0];

    const token = jwt.sign(

      { role: "user", userId: String(user.id) },

      JWT_SECRET,

      { expiresIn: "2h" }

    );

    res.json({

      message: "Login successful",

      token,

      user: {

        id: user.id,

        username: user.username,

        coins: user.coins

      }

    });

  } catch (error) {

    console.error("User login failed:", error.message);

    res.status(500).json({

      error: "Login failed"

    });

  }

});

// 验证普通用户身份

function requireUser(req, res, next) {

  const header = req.headers.authorization || "";

  const token = header.startsWith("Bearer ")

    ? header.slice(7)

    : "";

  try {

    const data = jwt.verify(token, JWT_SECRET);

    if (data.role !== "user" || !data.userId) {

      return res.status(403).json({ error: "Forbidden" });

    }

    req.user = data;

    next();

  } catch {

    return res.status(401).json({ error: "Unauthorized" });

  }

}

// 查看当前用户资料和虚拟金币余额

app.get("/api/user/me", requireUser, async (req, res) => {

  try {

    const result = await pool.query(

      `SELECT id, username, coins, created_at

       FROM users WHERE id = $1`,

      [req.user.userId]

    );

    if (result.rows.length === 0) {

      return res.status(404).json({

        error: "User not found"

      });

    }

    res.json({

      user: result.rows[0]

    });

  } catch (error) {

    console.error("User profile failed:", error.message);

    res.status(500).json({

      error: "Could not load user profile"

    });

  }

});

async function startServer() {

  try {

    await initializeDatabase();

    app.listen(PORT, () => {

      console.log(

        "AA International backend running on port " + PORT

      );

    });

  } catch (error) {

    console.error("Server startup failed:", error.message);

    process.exit(1);

  }

}

startServer();
