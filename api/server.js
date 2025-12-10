const express = require("express");
const cors = require("cors");
const fs = require("fs");
const path = require("path");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

const app = express();
const PORT = 3000;
const JWT_SECRET = "cambia_questa_stringa_con_una_più_sicura";

// Percorso file utenti
const USERS_FILE = path.join(__dirname, "data", "users.json");

// Middleware
app.use(cors());
app.use(express.json());

// --- Utility per utenti ---

function loadUsers() {
  try {
    const raw = fs.readFileSync(USERS_FILE, "utf8");
    const data = JSON.parse(raw);
    if (Array.isArray(data)) return data;
    return [];
  } catch (err) {
    console.error("Errore leggendo users.json:", err);
    return [];
  }
}

function saveUsers(users) {
  try {
    fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2), "utf8");
  } catch (err) {
    console.error("Errore scrivendo users.json:", err);
  }
}

// Middleware di autenticazione con Bearer token
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ")
    ? authHeader.slice(7)
    : null;

  if (!token) {
    return res.status(401).json({ error: "Token mancante" });
  }

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = { username: payload.username };
    next();
  } catch (err) {
    return res.status(401).json({ error: "Token non valido" });
  }
}

// --- Rotte ---

// Healthcheck
app.get("/api/health", (req, res) => {
  res.json({ status: "ok", name: "beabook-api" });
});

// Registrazione
app.post("/api/auth/register", async (req, res) => {
  const { username, password } = req.body;

  if (
    !username ||
    !password ||
    typeof username !== "string" ||
    typeof password !== "string"
  ) {
    return res
      .status(400)
      .json({ error: "Username e password sono obbligatori" });
  }

  const trimmedUsername = username.trim();

  if (trimmedUsername.length < 3 || trimmedUsername.length > 20) {
    return res
      .status(400)
      .json({ error: "L'username deve avere tra 3 e 20 caratteri" });
  }

  if (password.length < 4) {
    return res
      .status(400)
      .json({ error: "La password deve avere almeno 4 caratteri" });
  }

  const users = loadUsers();

  if (users.find((u) => u.username === trimmedUsername)) {
    return res.status(409).json({ error: "Username già esistente" });
  }

  const passwordHash = await bcrypt.hash(password, 10);

  users.push({ username: trimmedUsername, passwordHash });
  saveUsers(users);

  const token = jwt.sign({ username: trimmedUsername }, JWT_SECRET, {
    expiresIn: "7d"
  });

  res.status(201).json({
    message: "Registrazione avvenuta con successo",
    token,
    user: { username: trimmedUsername }
  });
});

// Login
app.post("/api/auth/login", async (req, res) => {
  const { username, password } = req.body;

  if (
    !username ||
    !password ||
    typeof username !== "string" ||
    typeof password !== "string"
  ) {
    return res
      .status(400)
      .json({ error: "Username e password sono obbligatori" });
  }

  const trimmedUsername = username.trim();
  const users = loadUsers();
  const user = users.find((u) => u.username === trimmedUsername);

  if (!user) {
    return res.status(401).json({ error: "Credenziali non valide" });
  }

  const ok = await bcrypt.compare(password, user.passwordHash);
  if (!ok) {
    return res.status(401).json({ error: "Credenziali non valide" });
  }

  const token = jwt.sign({ username: trimmedUsername }, JWT_SECRET, {
    expiresIn: "7d"
  });

  res.json({
    message: "Login effettuato",
    token,
    user: { username: trimmedUsername }
  });
});

// "Chi sono" (richiede token)
app.get("/api/auth/me", authMiddleware, (req, res) => {
  res.json({ user: req.user });
});

// Avvio server
app.listen(PORT, () => {
  console.log(`beabook API in ascolto su http://localhost:${PORT}`);
});
