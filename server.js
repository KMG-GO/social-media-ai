
require("dotenv").config();

const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const rateLimit = require("express-rate-limit");
const { GoogleGenAI } = require("@google/genai");
const path = require("path");

const app = express();
const db = new Database("socialmedia.db");

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

if (!process.env.JWT_SECRET) {
  throw new Error("JWT_SECRET manquant dans les variables d'environnement");
}

const ai = process.env.GEMINI_API_KEY
  ? new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY })
  : null;

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  plan TEXT DEFAULT 'free',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS generations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  prompt TEXT NOT NULL,
  result TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(user_id) REFERENCES users(id)
);
`);

const limiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 20,
  message: {
    error: "Trop de demandes. Réessaie dans une minute."
  }
});

app.use("/api", limiter);

// AUTHENTIFICATION
function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : "";

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({
      error: "Connexion nécessaire."
    });
  }
}

function createToken(user) {
  return jwt.sign(
    { id: user.id, email: user.email },
    process.env.JWT_SECRET,
    { expiresIn: "7d" }
  );
}

// INSCRIPTION
app.post("/api/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({
        error: "Tous les champs sont obligatoires."
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        error: "Le mot de passe doit contenir au moins 8 caractères."
      });
    }

    const normalizedEmail = email.trim().toLowerCase();

    const exists = db.prepare(
      "SELECT id FROM users WHERE email = ?"
    ).get(normalizedEmail);

    if (exists) {
      return res.status(409).json({
        error: "Cette adresse e-mail existe déjà."
      });
    }

    const hash = await bcrypt.hash(password, 12);

    const result = db.prepare(`
      INSERT INTO users (name, email, password)
      VALUES (?, ?, ?)
    `).run(name.trim(), normalizedEmail, hash);

    const user = {
      id: Number(result.lastInsertRowid),
      email: normalizedEmail
    };

    res.json({
      token: createToken(user),
      name: name.trim(),
      email: normalizedEmail,
      plan: "free"
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Erreur lors de l'inscription."
    });
  }
});

// CONNEXION
app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = db.prepare(
      "SELECT * FROM users WHERE email = ?"
    ).get((email || "").trim().toLowerCase());

    if (!user || !(await bcrypt.compare(password || "", user.password))) {
      return res.status(401).json({
        error: "E-mail ou mot de passe incorrect."
      });
    }

    res.json({
      token: createToken(user),
      name: user.name,
      email: user.email,
      plan: user.plan
    });

  } catch (error) {
    res.status(500).json({
      error: "Erreur de connexion."
    });
  }
});

// PROFIL UTILISATEUR
app.get("/api/me", auth, (req, res) => {
  const user = db.prepare(`
    SELECT id, name, email, plan
    FROM users
    WHERE id = ?
  `).get(req.user.id);

  if (!user) {
    return res.status(404).json({
      error: "Compte introuvable."
    });
  }

  res.json(user);
});

// COMPTER LES GÉNÉRATIONS DU JOUR
function todayCount(userId) {
  return db.prepare(`
    SELECT COUNT(*) AS total
    FROM generations
    WHERE user_id = ?
    AND date(created_at) = date('now')
  `).get(userId).total;
}

// GÉNÉRATION AVEC GEMINI
app.post("/api/generate", auth, async (req, res) => {
  try {
    const { topic, platform, style } = req.body;

    if (!topic || !platform || !style) {
      return res.status(400).json({
        error: "Remplis tous les champs."
      });
    }

    const user = db.prepare(
      "SELECT plan FROM users WHERE id = ?"
    ).get(req.user.id);

    if (!user) {
      return res.status(404).json({
        error: "Compte introuvable."
      });
    }

    const count = todayCount(req.user.id);

    if (user.plan === "free" && count >= 5) {
      return res.status(403).json({
        error: "Tu as utilisé tes 5 créations gratuites aujourd'hui.",
        limitReached: true
      });
    }

    if (!ai) {
      return res.status(503).json({
        error: "L'intelligence artificielle n'est pas configurée."
      });
    }

    const prompt = `
Tu es Social Media AI, un expert en marketing digital.

Crée une publication originale en français.

Sujet : ${String(topic).slice(0, 500)}
Réseau social : ${String(platform).slice(0, 50)}
Style : ${String(style).slice(0, 50)}

Donne :
1. Un texte accrocheur.
2. Un appel à l'action.
3. Des hashtags pertinents.

Réponds clairement et sans explication inutile.
`;

    const response = await ai.models.generateContent({
      model: "gemini-2.5-flash",
      contents: prompt
    });

    const result = response.text || "Aucun résultat généré.";

    db.prepare(`
      INSERT INTO generations (user_id, prompt, result)
      VALUES (?, ?, ?)
    `).run(req.user.id, topic, result);

    res.json({
      result,
      remaining: user.plan === "free"
        ? Math.max(0, 4 - count)
        : null
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "La génération a échoué. Réessaie."
    });
  }
});

// HISTORIQUE
app.get("/api/history", auth, (req, res) => {
  const history = db.prepare(`
    SELECT id, prompt, result, created_at
    FROM generations
    WHERE user_id = ?
    ORDER BY id DESC
    LIMIT 50
  `).all(req.user.id);

  res.json(history);
});

// ABONNEMENTS
app.get("/api/plans", (req, res) => {
  res.json([
    { name: "Gratuit", price: 0, dailyLimit: 5 },
    { name: "Pro", price: 3000, dailyLimit: "Illimité" },
    { name: "Premium", price: 5000, dailyLimit: "Illimité" },
    { name: "Entreprise", price: 10000, dailyLimit: "Illimité" }
  ]);
});

// PAIEMENT SASPAY : EN ATTENTE DE CONFIGURATION OFFICIELLE
app.post("/api/checkout", auth, (req, res) => {
  res.status(503).json({
    error: "Paiement en attente de configuration officielle SasPay et Mixx by Yas."
  });
});

// DÉMARRAGE DU SERVEUR
const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log("Social Media AI lancé sur le port " + PORT);
});
