// server.ts
import "dotenv/config";
import express from "express";
import path2 from "node:path";
import fs2 from "node:fs";
import crypto7 from "node:crypto";
import multer from "multer";
import { z as z2 } from "zod";
import { createServer as createViteServer } from "vite";

// server/db.ts
import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";
var DATA_DIR = path.resolve(process.cwd(), "data");
var POLICIES_DIR = path.resolve(DATA_DIR, "policies");
var DB_PATH = path.resolve(DATA_DIR, "policyai.sqlite");
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(POLICIES_DIR)) fs.mkdirSync(POLICIES_DIR, { recursive: true });
var db = new DatabaseSync(DB_PATH);
db.exec("PRAGMA journal_mode = WAL;");
db.exec("PRAGMA foreign_keys = ON;");
db.exec("PRAGMA busy_timeout = 5000;");
function initializeDatabase() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      full_name TEXT NOT NULL,
      department TEXT NOT NULL DEFAULT 'General',
      job_title TEXT NOT NULL DEFAULT 'Employee',
      role TEXT NOT NULL CHECK(role IN ('admin', 'employee')) DEFAULT 'employee',
      password_hash TEXT NOT NULL,
      is_active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      last_login_at TEXT
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS password_resets (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      expires_at TEXT NOT NULL,
      used_at TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS policy_documents (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      current_version_id TEXT,
      status TEXT NOT NULL CHECK(status IN ('active', 'archived')) DEFAULT 'active',
      created_by TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS policy_versions (
      id TEXT PRIMARY KEY,
      document_id TEXT NOT NULL,
      version_number TEXT NOT NULL,
      file_name TEXT NOT NULL,
      stored_path TEXT,
      content_sha256 TEXT NOT NULL,
      page_count INTEGER NOT NULL DEFAULT 0,
      chunk_count INTEGER NOT NULL DEFAULT 0,
      effective_date TEXT NOT NULL,
      expiry_date TEXT,
      is_active INTEGER NOT NULL DEFAULT 1,
      processing_status TEXT NOT NULL CHECK(processing_status IN ('processing', 'ready', 'failed')) DEFAULT 'ready',
      raw_pages_json TEXT NOT NULL DEFAULT '[]',
      uploaded_by TEXT,
      change_summary TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      FOREIGN KEY (document_id) REFERENCES policy_documents(id) ON DELETE CASCADE,
      FOREIGN KEY (uploaded_by) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS policy_chunks (
      id TEXT PRIMARY KEY,
      document_id TEXT NOT NULL,
      version_id TEXT NOT NULL,
      chunk_index INTEGER NOT NULL,
      page_number INTEGER NOT NULL,
      section_title TEXT NOT NULL DEFAULT '',
      content TEXT NOT NULL,
      token_estimate INTEGER NOT NULL DEFAULT 0,
      embedding_json TEXT,
      embedding_model TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (document_id) REFERENCES policy_documents(id) ON DELETE CASCADE,
      FOREIGN KEY (version_id) REFERENCES policy_versions(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS assessments (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      proposed_action TEXT NOT NULL,
      description TEXT NOT NULL,
      additional_context TEXT NOT NULL DEFAULT '',
      verdict TEXT NOT NULL CHECK(verdict IN ('COMPLIANT', 'NON-COMPLIANT', 'REQUIRES APPROVAL', 'INSUFFICIENT EVIDENCE')),
      evidence_strength TEXT NOT NULL CHECK(evidence_strength IN ('STRONG', 'MODERATE', 'LIMITED', 'INSUFFICIENT')),
      explanation TEXT NOT NULL,
      risks_json TEXT NOT NULL DEFAULT '[]',
      recommendations_json TEXT NOT NULL DEFAULT '[]',
      missing_info_json TEXT NOT NULL DEFAULT '[]',
      human_review_required INTEGER NOT NULL DEFAULT 0,
      approval_status TEXT NOT NULL CHECK(approval_status IN ('NOT_REQUIRED', 'PENDING', 'APPROVED', 'REJECTED', 'INFO_REQUESTED')) DEFAULT 'NOT_REQUIRED',
      model_used TEXT NOT NULL DEFAULT '',
      pipeline_meta_json TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS assessment_evidence (
      id TEXT PRIMARY KEY,
      assessment_id TEXT NOT NULL,
      chunk_id TEXT,
      document_id TEXT NOT NULL,
      document_title TEXT NOT NULL,
      version_number TEXT NOT NULL,
      page_number INTEGER NOT NULL,
      clause_reference TEXT NOT NULL,
      quoted_text TEXT NOT NULL,
      relevance_score REAL NOT NULL DEFAULT 0,
      rationale TEXT NOT NULL DEFAULT '',
      FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS approval_requests (
      id TEXT PRIMARY KEY,
      assessment_id TEXT NOT NULL UNIQUE,
      requested_by TEXT NOT NULL,
      reviewer_id TEXT,
      status TEXT NOT NULL CHECK(status IN ('PENDING', 'APPROVED', 'REJECTED', 'INFO_REQUESTED')) DEFAULT 'PENDING',
      reviewer_comments TEXT NOT NULL DEFAULT '',
      decided_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE,
      FOREIGN KEY (requested_by) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (reviewer_id) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS notifications (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      type TEXT NOT NULL DEFAULT 'info',
      related_type TEXT,
      related_id TEXT,
      is_read INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS feedback (
      id TEXT PRIMARY KEY,
      assessment_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      rating TEXT NOT NULL CHECK(rating IN ('HELPFUL', 'NOT_HELPFUL')),
      issue_type TEXT NOT NULL DEFAULT 'NONE',
      comments TEXT NOT NULL DEFAULT '',
      reviewed_by TEXT,
      review_status TEXT NOT NULL CHECK(review_status IN ('OPEN', 'REVIEWED', 'RESOLVED')) DEFAULT 'OPEN',
      created_at TEXT NOT NULL,
      FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (reviewed_by) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      user_email TEXT,
      action TEXT NOT NULL,
      entity_type TEXT NOT NULL,
      entity_id TEXT,
      details TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS chat_conversations (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      title TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS chat_messages (
      id TEXT PRIMARY KEY,
      conversation_id TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('user', 'assistant')),
      content TEXT NOT NULL,
      citations_json TEXT NOT NULL DEFAULT '[]',
      insufficient_evidence INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      FOREIGN KEY (conversation_id) REFERENCES chat_conversations(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS pipeline_runs (
      id TEXT PRIMARY KEY,
      assessment_id TEXT,
      user_id TEXT NOT NULL,
      query_text TEXT NOT NULL,
      stages_json TEXT NOT NULL,
      retrieved_chunks_json TEXT NOT NULL,
      duration_ms INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_policy_versions_doc ON policy_versions(document_id, is_active);
    CREATE INDEX IF NOT EXISTS idx_policy_versions_hash ON policy_versions(content_sha256);
    CREATE INDEX IF NOT EXISTS idx_policy_chunks_ver ON policy_chunks(version_id);
    CREATE INDEX IF NOT EXISTS idx_policy_chunks_doc ON policy_chunks(document_id);
    CREATE INDEX IF NOT EXISTS idx_assessments_user ON assessments(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_assessments_verdict ON assessments(verdict, category);
    CREATE INDEX IF NOT EXISTS idx_evidence_assessment ON assessment_evidence(assessment_id);
    CREATE INDEX IF NOT EXISTS idx_approvals_status ON approval_requests(status, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id, is_read, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_chat_messages_conv ON chat_messages(conversation_id, created_at ASC);
  `);
}
function isPathInsideDir(targetPath, baseDir) {
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(targetPath);
  return resolvedTarget.startsWith(resolvedBase + path.sep);
}
function nowIso() {
  return (/* @__PURE__ */ new Date()).toISOString();
}

// server/auth.ts
import crypto from "node:crypto";
var SESSION_TTL_HOURS = 24;
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}
function verifyPassword(password, storedHash) {
  const parts = storedHash.split(":");
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(keyHex, "hex");
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}
function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}
function createSession(userId) {
  const token = crypto.randomBytes(32).toString("hex");
  const tokenHash = hashToken(token);
  const createdAt = nowIso();
  const expiresAt = new Date(Date.now() + SESSION_TTL_HOURS * 60 * 60 * 1e3).toISOString();
  db.prepare(
    `INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)`
  ).run(tokenHash, userId, expiresAt, createdAt);
  db.prepare(`DELETE FROM sessions WHERE expires_at < ?`).run(createdAt);
  return { token, expiresAt };
}
function revokeSession(tokenHash) {
  db.prepare(`DELETE FROM sessions WHERE token_hash = ?`).run(tokenHash);
}
function revokeAllUserSessions(userId) {
  db.prepare(`DELETE FROM sessions WHERE user_id = ?`).run(userId);
}
function hasAdminAccount() {
  const row = db.prepare(`SELECT COUNT(*) as cnt FROM users WHERE role = 'admin'`).get();
  return row.cnt > 0;
}
function sanitizeUser(row) {
  return {
    id: row.id,
    email: row.email,
    full_name: row.full_name,
    department: row.department,
    job_title: row.job_title,
    role: row.role,
    is_active: row.is_active,
    created_at: row.created_at,
    last_login_at: row.last_login_at
  };
}
function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    res.status(401).json({ error: "Authentication required. Please sign in." });
    return;
  }
  const token = authHeader.slice(7).trim();
  if (!token) {
    res.status(401).json({ error: "Authentication token missing." });
    return;
  }
  const tokenHash = hashToken(token);
  const now = nowIso();
  const row = db.prepare(
    `SELECT u.id, u.email, u.full_name, u.department, u.job_title, u.role, u.is_active, u.created_at, u.last_login_at, s.expires_at
     FROM sessions s
     INNER JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ?`
  ).get(tokenHash);
  if (!row || row.expires_at < now) {
    if (row) revokeSession(tokenHash);
    res.status(401).json({ error: "Session expired. Please sign in again." });
    return;
  }
  if (!row.is_active) {
    revokeSession(tokenHash);
    res.status(403).json({ error: "Your account has been deactivated by an administrator." });
    return;
  }
  req.user = sanitizeUser(row);
  req.sessionTokenHash = tokenHash;
  next();
}
function requireAdmin(req, res, next) {
  if (!req.user) {
    res.status(401).json({ error: "Authentication required." });
    return;
  }
  if (req.user.role !== "admin") {
    res.status(403).json({ error: "Administrator privileges required for this action." });
    return;
  }
  next();
}

// server/seed.ts
import crypto3 from "node:crypto";

// server/rag/textChunker.ts
function cleanExtractedText(raw) {
  return raw.replace(/\r\n/g, "\n").replace(/\u00a0/g, " ").replace(/[ \t]+/g, " ").replace(/\n{3,}/g, "\n\n").trim();
}
function estimateTokens(text) {
  const words = text.trim().split(/\s+/).filter(Boolean).length;
  return Math.max(1, Math.round(words * 1.33));
}
function detectSectionHeading(line) {
  const trimmed = line.trim();
  if (!trimmed || trimmed.length > 90) return null;
  if (/^(section\s+\d+[\.\d]*[:\-\s]|[0-9]+(\.[0-9]+)*\.?\s+)[A-Z][A-Za-z0-9\s&/,()\-–]+$/.test(trimmed)) {
    return trimmed;
  }
  if (trimmed.length >= 4 && trimmed.length <= 55 && /^[A-Z0-9\s&/\-–:]+$/.test(trimmed) && /[A-Z]{2,}/.test(trimmed)) {
    return trimmed;
  }
  return null;
}
function splitLongParagraph(text, maxChars, overlapChars) {
  const sentences = text.match(/[^.!?]+[.!?]+(?:\s|$)|[^.!?]+$/g) ?? [text];
  const segments = [];
  let current = "";
  for (const rawSentence of sentences) {
    const sentence = rawSentence.trim();
    if (!sentence) continue;
    if (current.length + sentence.length + 1 <= maxChars) {
      current = current ? `${current} ${sentence}` : sentence;
    } else {
      if (current) segments.push(current);
      if (sentence.length > maxChars) {
        let start = 0;
        while (start < sentence.length) {
          segments.push(sentence.slice(start, start + maxChars));
          start += Math.max(1, maxChars - overlapChars);
        }
        current = "";
      } else {
        const tail = overlapChars > 0 && current ? current.slice(-overlapChars).trim() : "";
        const boundary = tail.indexOf(" ");
        const cleanTail = boundary >= 0 && boundary < tail.length - 1 ? tail.slice(boundary + 1) : "";
        current = cleanTail ? `${cleanTail} ${sentence}` : sentence;
      }
    }
  }
  if (current) segments.push(current);
  return segments;
}
function chunkPages(pages, options = {}) {
  const targetChunkChars = options.targetChunkChars ?? 850;
  const overlapChars = options.overlapChars ?? 120;
  const minChunkChars = options.minChunkChars ?? 60;
  const chunks = [];
  let chunkIndex = 0;
  let activeSection = "General Provisions";
  for (const page of pages) {
    const cleaned = cleanExtractedText(page.text);
    if (!cleaned) continue;
    const rawParagraphs = cleaned.split(/\n{2,}/).map((p) => p.trim()).filter(Boolean);
    let buffer = "";
    let bufferSection = activeSection;
    const flushBuffer = () => {
      const finalized = buffer.trim();
      if (finalized.length >= minChunkChars) {
        chunks.push({
          chunkIndex: chunkIndex++,
          pageNumber: page.pageNumber,
          sectionTitle: bufferSection,
          content: finalized,
          tokenEstimate: estimateTokens(finalized)
        });
      } else if (finalized.length > 0 && chunks.length > 0 && chunks[chunks.length - 1].pageNumber === page.pageNumber) {
        const prev = chunks[chunks.length - 1];
        prev.content = `${prev.content}

${finalized}`;
        prev.tokenEstimate = estimateTokens(prev.content);
      } else if (finalized.length > 0) {
        chunks.push({
          chunkIndex: chunkIndex++,
          pageNumber: page.pageNumber,
          sectionTitle: bufferSection,
          content: finalized,
          tokenEstimate: estimateTokens(finalized)
        });
      }
      buffer = "";
    };
    for (const para of rawParagraphs) {
      const lines = para.split("\n").map((l) => l.trim()).filter(Boolean);
      const firstLineHeading = lines.length > 0 ? detectSectionHeading(lines[0]) : null;
      if (firstLineHeading && lines.length === 1) {
        if (buffer.trim().length >= minChunkChars) flushBuffer();
        activeSection = firstLineHeading;
        bufferSection = activeSection;
        continue;
      }
      let body = para;
      if (firstLineHeading && lines.length > 1) {
        if (buffer.trim().length >= minChunkChars) flushBuffer();
        activeSection = firstLineHeading;
        bufferSection = activeSection;
        body = lines.slice(1).join(" ");
      }
      if (body.length > targetChunkChars) {
        if (buffer.trim().length > 0) flushBuffer();
        const slices = splitLongParagraph(body, targetChunkChars, overlapChars);
        for (const slice of slices) {
          chunks.push({
            chunkIndex: chunkIndex++,
            pageNumber: page.pageNumber,
            sectionTitle: activeSection,
            content: slice,
            tokenEstimate: estimateTokens(slice)
          });
        }
        continue;
      }
      if (!buffer) {
        bufferSection = activeSection;
        buffer = body;
      } else if (buffer.length + body.length + 2 <= targetChunkChars) {
        buffer = `${buffer}

${body}`;
      } else {
        flushBuffer();
        bufferSection = activeSection;
        buffer = body;
      }
    }
    flushBuffer();
  }
  return chunks;
}

// server/rag/pdfProcessor.ts
import crypto2 from "node:crypto";
function isValidPdfBuffer(buffer) {
  if (!buffer || buffer.length < 5) return false;
  return buffer.subarray(0, 5).toString("ascii") === "%PDF-";
}
function computeSha256(buffer) {
  return crypto2.createHash("sha256").update(buffer).digest("hex");
}
async function extractPdfPages(buffer) {
  if (!isValidPdfBuffer(buffer)) {
    throw new Error("Uploaded file is not a valid PDF document (invalid file header).");
  }
  const sha256 = computeSha256(buffer);
  const pdfjs = await import("pdfjs-dist/legacy/build/pdf.mjs");
  const data = new Uint8Array(buffer);
  const loadingTask = pdfjs.getDocument({
    data,
    useSystemFonts: true,
    disableFontFace: true,
    verbosity: 0
  });
  const pdfDoc = await loadingTask.promise;
  const pageCount = pdfDoc.numPages;
  const pages = [];
  let totalChars = 0;
  try {
    for (let pageNum = 1; pageNum <= pageCount; pageNum++) {
      const page = await pdfDoc.getPage(pageNum);
      const textContent = await page.getTextContent();
      const items = textContent.items;
      const lines = [];
      let currentLine = "";
      let lastY = null;
      for (const item of items) {
        const str = item.str ?? "";
        const y = Array.isArray(item.transform) ? item.transform[5] : null;
        if (lastY !== null && y !== null && Math.abs(y - lastY) > 6) {
          if (currentLine.trim()) lines.push(currentLine.trim());
          currentLine = str;
        } else {
          currentLine = currentLine && str ? `${currentLine} ${str}` : `${currentLine}${str}`;
        }
        if (item.hasEOL && currentLine.trim()) {
          lines.push(currentLine.trim());
          currentLine = "";
          lastY = null;
        } else {
          lastY = y;
        }
      }
      if (currentLine.trim()) lines.push(currentLine.trim());
      const pageText = lines.join("\n").replace(/[ \t]{2,}/g, " ").trim();
      totalChars += pageText.length;
      pages.push({ pageNumber: pageNum, text: pageText });
    }
  } finally {
    await loadingTask.destroy();
  }
  if (totalChars === 0) {
    throw new Error("Could not extract readable text from this PDF. Scanned image-only PDFs require OCR before upload.");
  }
  return { pages, pageCount, sha256, totalChars };
}

// server/ai/geminiClient.ts
import { GoogleGenAI } from "@google/genai";
var GEMINI_MODEL = "gemini-helium";
var GEMINI_FAST_MODEL = "gemini-3.5-flash-lite";
var GEMINI_EMBEDDING_MODEL = "gemini-embedding-2";
var cachedClient = null;
function isGeminiConfigured() {
  const key = process.env.GEMINI_API_KEY?.trim();
  return Boolean(key && key !== "MY_GEMINI_API_KEY");
}
function getGeminiClient() {
  if (!isGeminiConfigured()) {
    throw new Error(
      "GEMINI_API_KEY is not configured. Please add it in Settings > Secrets to enable AI compliance evaluation."
    );
  }
  if (!cachedClient) {
    cachedClient = new GoogleGenAI({
      apiKey: process.env.GEMINI_API_KEY,
      httpOptions: { headers: { "User-Agent": "aistudio-build" } }
    });
  }
  return cachedClient;
}
async function withRetry(fn, attempts = 2, baseDelayMs = 450) {
  let lastError;
  for (let i = 0; i < attempts; i++) {
    try {
      return await fn();
    } catch (err) {
      lastError = err;
      const msg = err instanceof Error ? err.message : String(err);
      const isTransient = /429|503|500|timeout|network|ECONNRESET|temporar/i.test(msg);
      if (!isTransient || i === attempts - 1) break;
      await new Promise((r) => setTimeout(r, baseDelayMs * Math.pow(2, i)));
    }
  }
  throw lastError;
}

// server/rag/embeddings.ts
async function embedText(text) {
  if (!isGeminiConfigured() || !text.trim()) {
    return { vector: null, model: "bm25-only", usedFallback: true };
  }
  try {
    const ai = getGeminiClient();
    const res = await withRetry(
      () => ai.models.embedContent({
        model: GEMINI_EMBEDDING_MODEL,
        contents: [text.slice(0, 6e3)]
      })
    );
    const values = res.embeddings?.[0]?.values;
    if (Array.isArray(values) && values.length > 0) {
      return { vector: values, model: GEMINI_EMBEDDING_MODEL, usedFallback: false };
    }
    return { vector: null, model: "bm25-only", usedFallback: true };
  } catch {
    return { vector: null, model: "bm25-only", usedFallback: true };
  }
}
async function embedBatch(texts) {
  if (!isGeminiConfigured() || texts.length === 0) {
    return texts.map(() => null);
  }
  const results = new Array(texts.length).fill(null);
  const CONCURRENCY = 4;
  try {
    const ai = getGeminiClient();
    for (let i = 0; i < texts.length; i += CONCURRENCY) {
      const slice = texts.slice(i, i + CONCURRENCY);
      const batchVectors = await Promise.all(
        slice.map(async (text) => {
          if (!text.trim()) return null;
          try {
            const res = await withRetry(
              () => ai.models.embedContent({
                model: GEMINI_EMBEDDING_MODEL,
                contents: text.slice(0, 6e3)
              })
            );
            const values = res.embeddings?.[0]?.values;
            return Array.isArray(values) && values.length > 0 ? values : null;
          } catch {
            return null;
          }
        })
      );
      batchVectors.forEach((vec, idx) => {
        results[i + idx] = vec;
      });
    }
  } catch {
  }
  return results;
}

// server/seed.ts
var SAMPLE_POLICIES = [
  {
    title: "Data Privacy & Protection Policy",
    category: "Data Privacy",
    description: "Standards for collecting, storing, transferring, and anonymizing personal and customer data.",
    versionNumber: "2.0",
    effectiveDate: "2026-01-01",
    expiryDate: "2027-12-31",
    changeSummary: "Added explicit prohibition on unapproved external AI tools receiving customer PII and cross-border SCC requirements.",
    previousVersion: {
      versionNumber: "1.0",
      effectiveDate: "2025-01-01",
      expiryDate: "2025-12-31",
      changeSummary: "Initial baseline data privacy rules.",
      pages: [
        {
          pageNumber: 1,
          text: `1. Purpose and Scope
This Data Privacy Policy establishes minimum protections for personal data processed by the company across all regions.

2. Customer Data Sharing
Employees must not share identifiable customer records with external vendors unless a signed Data Processing Agreement (DPA) is on file with Legal.

3. Retention
Customer support transcripts may be retained for up to 36 months for service quality audits.`
        }
      ]
    },
    pages: [
      {
        pageNumber: 1,
        text: `1. Purpose and Data Classification
This policy governs the collection, processing, storage, and transfer of all personal data and customer records handled by employees and contractors. Data is classified into four tiers: Public, Internal, Confidential, and Restricted PII (including government IDs, payment card numbers, health information, and customer contact records).

2. Permissible Data Collection and Minimization
Employees may collect only the minimum personal data strictly required for a documented business purpose. Before initiating any new data collection workflow, project leads must document the retention period and legal basis in the Privacy Register.`
      },
      {
        pageNumber: 2,
        text: `3. External Transfers and Third-Party Processors
Sharing Confidential or Restricted PII with external vendors, cloud services, or research partners is strictly prohibited unless: (a) a signed Data Processing Agreement (DPA) is executed by Legal, and (b) Information Security completes a vendor security review. Cross-border transfers outside the originating jurisdiction require approved Standard Contractual Clauses (SCCs) and prior written approval from the Data Protection Officer (DPO).

4. Use of External AI and Public Tools
Employees MUST NOT upload, paste, or transmit Restricted PII, customer names, financial account numbers, or confidential source code into public or unapproved third-party AI tools, chatbots, or personal cloud drives. Anonymized or synthetic datasets may be used for internal experimentation without prior approval provided no re-identification is possible.`
      },
      {
        pageNumber: 3,
        text: `5. Data Retention and Deletion
Customer support transcripts and analytics logs containing personal identifiers must be purged or irreversibly anonymized within 24 months unless subject to an active legal hold. Employee requests to export bulk customer databases (>500 records) require prior written approval from both the department VP and the DPO.

6. Incident Notification
Any suspected unauthorized disclosure, misdirected email containing personal data, or lost unencrypted device must be reported to Security Operations within 2 hours of discovery.`
      }
    ]
  },
  {
    title: "Information Security & Access Control Policy",
    category: "Information Security",
    description: "Security controls governing authentication, software installation, encryption, and device protection.",
    versionNumber: "2.1",
    effectiveDate: "2026-02-01",
    expiryDate: "2028-01-31",
    changeSummary: "Mandated hardware-backed MFA for production access and formalized approved software list.",
    pages: [
      {
        pageNumber: 1,
        text: `1. Authentication and Access Control
All corporate accounts must enforce multi-factor authentication (MFA). Production infrastructure and financial systems require phishing-resistant MFA (FIDO2 hardware key or platform passkey). Shared passwords and plaintext credential files are strictly prohibited.

2. Principle of Least Privilege
Access to internal repositories, customer databases, and admin consoles is granted strictly on a least-privilege basis and reviewed quarterly. Temporary elevated production access requires a ticket approved by the Engineering Manager and expires automatically after 4 hours.`
      },
      {
        pageNumber: 2,
        text: `3. Software Installation and Browser Extensions
Employees may freely install applications listed in the Company Approved Software Catalog (including standard IDE tooling, Slack, and office productivity suites). Installing unapproved desktop software, third-party VPN clients, or browser extensions with broad read/write page permissions on company-managed laptops requires prior approval from Information Security.

4. Encryption and Device Security
All company laptops must maintain full-disk encryption (FileVault or BitLocker) and automatic screen locking after 5 minutes of inactivity. Connecting personal USB flash drives to corporate machines to transfer confidential documents is prohibited.`
      },
      {
        pageNumber: 3,
        text: `5. Network Security and Public Wi-Fi
When working over public Wi-Fi networks (airports, cafes, hotels), employees must connect through the corporate WireGuard VPN before accessing internal applications or source repositories. Hosting public-facing staging environments without authentication is strictly non-compliant.`
      }
    ]
  },
  {
    title: "Remote & Hybrid Work Policy",
    category: "Remote Work",
    description: "Guidelines for domestic hybrid schedules, international remote work, and home office equipment stipends.",
    versionNumber: "3.0",
    effectiveDate: "2026-01-15",
    expiryDate: "2027-06-30",
    changeSummary: "Clarified 20-day international remote work cap with mandatory HR and Tax review.",
    pages: [
      {
        pageNumber: 1,
        text: `1. Hybrid Work Eligibility
Full-time employees in eligible roles may work remotely up to 2 days per week (typically Tuesday/Thursday in-office core days, subject to team coordination) without additional executive approval. Requests for fully remote domestic arrangements require written approval from the Department VP and People Operations.

2. Home Office Stipend
Upon onboarding, full-time employees receive a one-time $1,000 home office equipment reimbursement for ergonomic chairs, external monitors, lighting, or desks. Receipts must be submitted within 60 days of purchase. Non-office luxury items (gaming consoles, televisions, personal appliances) are ineligible.`
      },
      {
        pageNumber: 2,
        text: `3. Working from Abroad (International Remote Work)
Employees may request to work temporarily from outside their country of employment for up to 20 business days per calendar year. Every international remote work request requires advance written approval from both the direct manager and HR/Tax Compliance at least 15 business days prior to travel, due to permanent establishment, payroll tax, and data residency restrictions. Working remotely from sanctioned or embargoed jurisdictions is strictly prohibited.

4. Workspace Confidentiality
When working remotely in shared living spaces or co-working venues, employees must use privacy screen filters and headphones for confidential meetings.`
      }
    ]
  },
  {
    title: "Procurement, Expenses & Business Travel Policy",
    category: "Procurement",
    description: "Spending thresholds, vendor onboarding, business travel approvals, and corporate card rules.",
    versionNumber: "1.4",
    effectiveDate: "2026-01-01",
    expiryDate: "2027-12-31",
    changeSummary: "Updated software SaaS purchase thresholds and flight class guidelines.",
    pages: [
      {
        pageNumber: 1,
        text: `1. Expense Approval Thresholds
Individual business purchases under $500 using an approved corporate card require only post-purchase receipt submission and manager review during monthly reconciliation. Purchases between $500 and $5,000 require pre-approval from the direct manager. Purchases exceeding $5,000 require written approval from the Department VP and Finance, plus three competitive vendor quotes for contracts over $25,000.

2. New SaaS & Vendor Onboarding
No employee may sign an annual vendor contract, software license agreement, or auto-renewing SaaS subscription without prior Legal and Security review, regardless of dollar amount. Free trials involving company email or internal data must stay within the trial sandbox.`
      },
      {
        pageNumber: 2,
        text: `3. Business Travel and Flights
Domestic flights must be booked in Economy class at least 14 days in advance whenever feasible. International flights exceeding 8 continuous flight hours may be booked in Premium Economy without exception; Business class tickets require written approval from the CFO or CEO prior to booking.

4. Lodging and Meals
Hotel stays are reimbursable up to $250/night in standard cities and $350/night in designated high-cost metros (San Francisco, New York, London, Tokyo, Singapore). Daily meal per diem limits are $85/day domestic and $115/day international. Alcohol is not reimbursable for solo employee meals.`
      }
    ]
  },
  {
    title: "External Communications & Social Media Policy",
    category: "External Communication",
    description: "Rules for press interviews, conference talks, open-source publishing, and public social media.",
    versionNumber: "1.2",
    effectiveDate: "2026-01-01",
    expiryDate: "2027-12-31",
    changeSummary: "Added open-source contribution checklist and speaking engagement clearance.",
    pages: [
      {
        pageNumber: 1,
        text: `1. Media and Press Inquiries
Only designated corporate spokespersons may speak on behalf of the company to journalists, analysts, or investors. Employees receiving direct press inquiries must politely decline comment and forward the request to Corporate Communications within 4 business hours.

2. Conference Talks and Academic Papers
Employees may speak at industry conferences or publish technical blog posts discussing publicly released product capabilities, provided they submit the abstract and slide deck to Legal and Corporate Communications for review at least 10 business days before publication or presentation. Publishing internal architecture diagrams, customer names without written consent, or unreleased roadmap dates is strictly prohibited.`
      },
      {
        pageNumber: 2,
        text: `3. Social Media Guidelines
Employees may identify their employer on professional profiles (such as LinkedIn) and share publicly posted company announcements. Employees must never disclose confidential financial metrics, internal disputes, or unannounced acquisitions on social media.

4. Open-Source Contributions
Contributing bug fixes to existing third-party open-source dependencies used by the company is permitted on company time up to 4 hours per week. Releasing a new standalone open-source repository owned by the company requires prior Engineering Director and Legal IP approval.`
      }
    ]
  },
  {
    title: "Human Resources & Code of Conduct Policy",
    category: "Human Resources",
    description: "Standards for gifts, conflicts of interest, workplace ethics, and secondary employment.",
    versionNumber: "2.0",
    effectiveDate: "2026-01-01",
    expiryDate: "2028-12-31",
    changeSummary: "Updated vendor gift cap to $75 and secondary employment disclosure requirements.",
    pages: [
      {
        pageNumber: 1,
        text: `1. Gifts, Meals, and Hospitality
Employees may accept modest business meals or promotional items from vendors or clients valued at $75 or less per occasion (and no more than $250 cumulative per vendor per year) without prior approval. Cash, gift cards, or gifts exceeding $75 MUST be declined or reported to HR and Ethics Compliance within 5 business days for approval.

2. Conflicts of Interest and Secondary Employment
Employees must disclose any financial interest in a competitor, supplier, or customer, as well as any family relationship with a candidate or vendor contact. Taking paid freelance or secondary consulting work in the same industry requires prior written approval from HR and the direct manager to confirm no conflict of interest or intellectual property overlap.`
      }
    ]
  }
];
async function backfillMissingEmbeddings() {
  const missing = db.prepare(
    `SELECT c.id, c.section_title, c.content, d.title as doc_title
     FROM policy_chunks c
     INNER JOIN policy_versions v ON v.id = c.version_id
     INNER JOIN policy_documents d ON d.id = c.document_id
     WHERE d.status = 'active' AND v.is_active = 1 AND c.embedding_json IS NULL`
  ).all();
  if (missing.length === 0) return 0;
  const vectors = await embedBatch(
    missing.map((m) => `${m.doc_title} | ${m.section_title}
${m.content}`)
  );
  const updateStmt = db.prepare(
    `UPDATE policy_chunks SET embedding_json = ?, embedding_model = 'gemini-embedding-2' WHERE id = ?`
  );
  let filled = 0;
  missing.forEach((m, idx) => {
    const vec = vectors[idx];
    if (vec) {
      updateStmt.run(JSON.stringify(vec), m.id);
      filled++;
    }
  });
  return filled;
}
async function seedSamplePoliciesIfEmpty() {
  const existing = db.prepare(`SELECT COUNT(*) as cnt FROM policy_documents`).get();
  if (existing.cnt > 0) {
    const backfilled = await backfillMissingEmbeddings();
    if (backfilled > 0) {
      console.log(`Backfilled ${backfilled} missing chunk embeddings.`);
    }
    return { seeded: false, count: existing.cnt };
  }
  const now = nowIso();
  const insertDoc = db.prepare(
    `INSERT INTO policy_documents (id, title, category, description, current_version_id, status, created_by, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, 'active', NULL, ?, ?)`
  );
  const insertVersion = db.prepare(
    `INSERT INTO policy_versions (id, document_id, version_number, file_name, stored_path, content_sha256, page_count, chunk_count, effective_date, expiry_date, is_active, processing_status, raw_pages_json, uploaded_by, change_summary, created_at)
     VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, 'ready', ?, NULL, ?, ?)`
  );
  const insertChunk = db.prepare(
    `INSERT INTO policy_chunks (id, document_id, version_id, chunk_index, page_number, section_title, content, token_estimate, embedding_json, embedding_model, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const policy of SAMPLE_POLICIES) {
    const docId = crypto3.randomUUID();
    const currentVerId = crypto3.randomUUID();
    insertDoc.run(docId, policy.title, policy.category, policy.description, currentVerId, now, now);
    if (policy.previousVersion) {
      const prevVerId = crypto3.randomUUID();
      const prevChunks = chunkPages(policy.previousVersion.pages);
      const prevHash = computeSha256(Buffer.from(JSON.stringify(policy.previousVersion.pages)));
      const prevFileName = `${policy.title.toLowerCase().replace(/[^a-z0-9]+/g, "_")}_v${policy.previousVersion.versionNumber}.pdf`;
      insertVersion.run(
        prevVerId,
        docId,
        policy.previousVersion.versionNumber,
        prevFileName,
        prevHash,
        policy.previousVersion.pages.length,
        prevChunks.length,
        policy.previousVersion.effectiveDate,
        policy.previousVersion.expiryDate,
        0,
        JSON.stringify(policy.previousVersion.pages),
        policy.previousVersion.changeSummary,
        "2025-01-01T09:00:00.000Z"
      );
      for (const ch of prevChunks) {
        insertChunk.run(
          crypto3.randomUUID(),
          docId,
          prevVerId,
          ch.chunkIndex,
          ch.pageNumber,
          ch.sectionTitle,
          ch.content,
          ch.tokenEstimate,
          null,
          "archived-version",
          "2025-01-01T09:00:00.000Z"
        );
      }
    }
    const activeChunks = chunkPages(policy.pages);
    const activeHash = computeSha256(Buffer.from(JSON.stringify(policy.pages)));
    const fileName = `${policy.title.toLowerCase().replace(/[^a-z0-9]+/g, "_")}_v${policy.versionNumber}.pdf`;
    insertVersion.run(
      currentVerId,
      docId,
      policy.versionNumber,
      fileName,
      activeHash,
      policy.pages.length,
      activeChunks.length,
      policy.effectiveDate,
      policy.expiryDate,
      1,
      JSON.stringify(policy.pages),
      policy.changeSummary,
      now
    );
    const embeddings = await embedBatch(
      activeChunks.map((c) => `${policy.title} | ${c.sectionTitle}
${c.content}`)
    );
    activeChunks.forEach((ch, idx) => {
      const vec = embeddings[idx];
      insertChunk.run(
        crypto3.randomUUID(),
        docId,
        currentVerId,
        ch.chunkIndex,
        ch.pageNumber,
        ch.sectionTitle,
        ch.content,
        ch.tokenEstimate,
        vec ? JSON.stringify(vec) : null,
        vec ? "gemini-embedding-2" : "bm25-ready",
        now
      );
    });
  }
  return { seeded: true, count: SAMPLE_POLICIES.length };
}

// server/rag/vectorMath.ts
function cosineSimilarity(a, b) {
  if (a.length === 0 || b.length === 0 || a.length !== b.length) return 0;
  let dot = 0;
  let magA = 0;
  let magB = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    magA += a[i] * a[i];
    magB += b[i] * b[i];
  }
  const denom = Math.sqrt(magA) * Math.sqrt(magB);
  return denom === 0 ? 0 : dot / denom;
}
var STOP_WORDS = /* @__PURE__ */ new Set([
  "the",
  "a",
  "an",
  "and",
  "or",
  "but",
  "if",
  "then",
  "else",
  "when",
  "at",
  "by",
  "for",
  "with",
  "about",
  "against",
  "between",
  "into",
  "through",
  "during",
  "before",
  "after",
  "above",
  "below",
  "to",
  "from",
  "up",
  "down",
  "in",
  "out",
  "on",
  "off",
  "over",
  "under",
  "again",
  "further",
  "once",
  "here",
  "there",
  "where",
  "why",
  "how",
  "all",
  "any",
  "both",
  "each",
  "few",
  "more",
  "most",
  "other",
  "some",
  "such",
  "no",
  "nor",
  "not",
  "only",
  "own",
  "same",
  "so",
  "than",
  "too",
  "very",
  "can",
  "will",
  "just",
  "should",
  "now",
  "is",
  "are",
  "was",
  "were",
  "be",
  "been",
  "being",
  "have",
  "has",
  "had",
  "do",
  "does",
  "did",
  "of",
  "this",
  "that",
  "these",
  "those",
  "we",
  "our",
  "you",
  "your",
  "they",
  "their",
  "it",
  "its",
  "may",
  "might",
  "must"
]);
function tokenize(text) {
  return text.toLowerCase().replace(/[^a-z0-9\s\-]/g, " ").split(/\s+/).filter((token) => token.length >= 2 && !STOP_WORDS.has(token));
}
function computeBm25Scores(query, documents, k1 = 1.5, b = 0.75) {
  const queryTerms = tokenize(query);
  const scoreMap = /* @__PURE__ */ new Map();
  if (queryTerms.length === 0 || documents.length === 0) return scoreMap;
  const tokenizedDocs = documents.map((d) => ({
    id: d.id,
    tokens: tokenize(d.text)
  }));
  const avgdl = tokenizedDocs.reduce((sum, d) => sum + d.tokens.length, 0) / tokenizedDocs.length || 1;
  const N = tokenizedDocs.length;
  const docFreq = /* @__PURE__ */ new Map();
  const uniqueQueryTerms = Array.from(new Set(queryTerms));
  for (const term of uniqueQueryTerms) {
    let count = 0;
    for (const d of tokenizedDocs) {
      if (d.tokens.includes(term)) count++;
    }
    docFreq.set(term, count);
  }
  for (const d of tokenizedDocs) {
    const tf = /* @__PURE__ */ new Map();
    for (const token of d.tokens) {
      tf.set(token, (tf.get(token) ?? 0) + 1);
    }
    let score = 0;
    const dl = d.tokens.length || 1;
    for (const term of uniqueQueryTerms) {
      const df = docFreq.get(term) ?? 0;
      if (df === 0) continue;
      const f = tf.get(term) ?? 0;
      if (f === 0) continue;
      const idf = Math.log(1 + (N - df + 0.5) / (df + 0.5));
      const num = f * (k1 + 1);
      const denom = f + k1 * (1 - b + b * (dl / avgdl));
      score += idf * (num / denom);
    }
    scoreMap.set(d.id, score);
  }
  return scoreMap;
}
function reciprocalRankFusion(denseRankings, lexicalRankings, k = 60) {
  const denseMap = /* @__PURE__ */ new Map();
  denseRankings.filter((item) => item.score > 0).sort((a, b) => b.score - a.score).forEach((item, idx) => denseMap.set(item.id, { rank: idx + 1, score: item.score }));
  const lexMap = /* @__PURE__ */ new Map();
  lexicalRankings.filter((item) => item.score > 0).sort((a, b) => b.score - a.score).forEach((item, idx) => lexMap.set(item.id, { rank: idx + 1, score: item.score }));
  const allIds = /* @__PURE__ */ new Set([...denseMap.keys(), ...lexMap.keys()]);
  const fused = [];
  for (const id of allIds) {
    const d = denseMap.get(id);
    const l = lexMap.get(id);
    const rrfScore = (d ? 1 / (k + d.rank) : 0) + (l ? 1 / (k + l.rank) : 0);
    fused.push({
      id,
      denseScore: d?.score ?? 0,
      lexicalScore: l?.score ?? 0,
      rrfScore
    });
  }
  return fused.sort((a, b) => b.rrfScore - a.rrfScore);
}
function isPolicyVersionEffective(effectiveDate, expiryDate, referenceDate = (/* @__PURE__ */ new Date()).toISOString().slice(0, 10)) {
  const ref = referenceDate.slice(0, 10);
  const eff = effectiveDate.slice(0, 10);
  if (eff > ref) return false;
  if (expiryDate && expiryDate.slice(0, 10) < ref) return false;
  return true;
}
function computeSimpleLineDiff(oldText, newText) {
  const oldLines = oldText.split("\n").map((l) => l.trim()).filter(Boolean);
  const newLines = newText.split("\n").map((l) => l.trim()).filter(Boolean);
  const oldSet = new Set(oldLines);
  const newSet = new Set(newLines);
  const result = [];
  let i = 0;
  let j = 0;
  while (i < oldLines.length || j < newLines.length) {
    if (i < oldLines.length && j < newLines.length && oldLines[i] === newLines[j]) {
      result.push({ type: "unchanged", text: oldLines[i] });
      i++;
      j++;
    } else if (i < oldLines.length && !newSet.has(oldLines[i])) {
      result.push({ type: "removed", text: oldLines[i] });
      i++;
    } else if (j < newLines.length && !oldSet.has(newLines[j])) {
      result.push({ type: "added", text: newLines[j] });
      j++;
    } else {
      if (i < oldLines.length) {
        result.push({ type: "removed", text: oldLines[i] });
        i++;
      }
      if (j < newLines.length) {
        result.push({ type: "added", text: newLines[j] });
        j++;
      }
    }
  }
  return result;
}

// server/rag/ragPipeline.ts
import crypto4 from "node:crypto";

// server/rag/retriever.ts
function retrievePolicyChunks(query, queryVector, options = {}) {
  const topK = options.topK ?? 12;
  const refDate = options.referenceDate ?? (/* @__PURE__ */ new Date()).toISOString().slice(0, 10);
  const rows = db.prepare(
    `SELECT c.id, c.document_id, c.version_id, c.page_number, c.section_title, c.content, c.embedding_json,
            d.title AS document_title, d.category,
            v.version_number, v.effective_date, v.expiry_date
     FROM policy_chunks c
     INNER JOIN policy_versions v ON v.id = c.version_id
     INNER JOIN policy_documents d ON d.id = c.document_id
     WHERE d.status = 'active'
       AND v.is_active = 1
       AND v.processing_status = 'ready'`
  ).all();
  const effectiveRows = rows.filter((r) => isPolicyVersionEffective(r.effective_date, r.expiry_date, refDate));
  if (effectiveRows.length === 0) {
    return { candidates: [], totalActiveChunks: 0, usedDenseVectors: false };
  }
  const rowMap = /* @__PURE__ */ new Map();
  effectiveRows.forEach((r) => rowMap.set(r.id, r));
  const bm25Scores = computeBm25Scores(
    query,
    effectiveRows.map((r) => ({
      id: r.id,
      text: `${r.document_title} ${r.category} ${r.section_title} ${r.content}`
    }))
  );
  const lexicalRankings = effectiveRows.map((r) => ({
    id: r.id,
    score: bm25Scores.get(r.id) ?? 0
  }));
  const denseRankings = [];
  let usedDenseVectors = false;
  if (queryVector && queryVector.length > 0) {
    for (const row of effectiveRows) {
      if (!row.embedding_json) continue;
      try {
        const vec = JSON.parse(row.embedding_json);
        if (Array.isArray(vec) && vec.length === queryVector.length) {
          usedDenseVectors = true;
          const sim = cosineSimilarity(queryVector, vec);
          if (sim > 0.15) denseRankings.push({ id: row.id, score: sim });
        }
      } catch {
      }
    }
  }
  const fused = reciprocalRankFusion(denseRankings, lexicalRankings, 60);
  const boosted = fused.map((item) => {
    const row = rowMap.get(item.id);
    const categoryBoost = options.category && row.category.toLowerCase() === options.category.toLowerCase() ? 1.15 : 1;
    const adjusted = item.rrfScore * categoryBoost;
    return { ...item, adjusted };
  });
  boosted.sort((a, b) => b.adjusted - a.adjusted);
  const maxScore = boosted[0]?.adjusted || 1;
  const candidates = boosted.slice(0, topK).map((item) => {
    const row = rowMap.get(item.id);
    const normalized = Math.min(1, item.adjusted / maxScore);
    return {
      id: row.id,
      documentId: row.document_id,
      versionId: row.version_id,
      documentTitle: row.document_title,
      category: row.category,
      versionNumber: row.version_number,
      effectiveDate: row.effective_date,
      expiryDate: row.expiry_date,
      pageNumber: row.page_number,
      sectionTitle: row.section_title,
      content: row.content,
      denseScore: Number(item.denseScore.toFixed(4)),
      lexicalScore: Number(item.lexicalScore.toFixed(4)),
      rrfScore: Number(item.rrfScore.toFixed(5)),
      rerankScore: Number(normalized.toFixed(4)),
      relevanceScore: Number(normalized.toFixed(4))
    };
  });
  return { candidates, totalActiveChunks: effectiveRows.length, usedDenseVectors };
}

// server/rag/reranker.ts
var RERANK_TIMEOUT_MS = 8e3;
async function rerankChunks(query, candidates, topN = 6) {
  if (candidates.length === 0) {
    return { chunks: [], method: "hybrid-rrf" };
  }
  if (candidates.length <= 2 || !isGeminiConfigured()) {
    return { chunks: candidates.slice(0, topN), method: "hybrid-rrf" };
  }
  try {
    const ai = getGeminiClient();
    const passageList = candidates.map((c, idx) => ({
      index: idx,
      document: c.documentTitle,
      page: c.pageNumber,
      section: c.sectionTitle,
      text: c.content.slice(0, 420)
    }));
    const rerankPromise = ai.interactions.create({
      model: GEMINI_FAST_MODEL,
      system_instruction: "You are a precision cross-encoder relevance reranker for enterprise policy compliance. Score each passage from 0.0 (irrelevant) to 1.0 (directly governs the proposed action or question). Be strict: incidental keyword overlap without governing relevance should score below 0.3.",
      input: JSON.stringify({ query, passages: passageList }),
      generation_config: { thinking_level: "minimal" },
      response_format: {
        type: "text",
        mime_type: "application/json",
        schema: {
          type: "object",
          properties: {
            scores: {
              type: "array",
              items: {
                type: "object",
                properties: {
                  index: { type: "integer" },
                  score: { type: "number" }
                },
                required: ["index", "score"]
              }
            }
          },
          required: ["scores"]
        }
      },
      store: false
    });
    let timer;
    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("Rerank timeout")), RERANK_TIMEOUT_MS);
    });
    const interaction = await Promise.race([rerankPromise, timeoutPromise]).finally(() => {
      if (timer) clearTimeout(timer);
    });
    const parsed = JSON.parse(interaction.output_text?.trim() || "{}");
    if (!Array.isArray(parsed.scores) || parsed.scores.length === 0) {
      return { chunks: candidates.slice(0, topN), method: "hybrid-rrf" };
    }
    const scoreMap = /* @__PURE__ */ new Map();
    for (const s of parsed.scores) {
      if (typeof s.index === "number" && typeof s.score === "number") {
        scoreMap.set(s.index, Math.max(0, Math.min(1, s.score)));
      }
    }
    const reranked = candidates.map((chunk, idx) => {
      const crossScore = scoreMap.get(idx) ?? chunk.relevanceScore * 0.5;
      const combined = Number((crossScore * 0.8 + chunk.relevanceScore * 0.2).toFixed(4));
      return {
        ...chunk,
        rerankScore: Number(crossScore.toFixed(4)),
        relevanceScore: combined
      };
    }).sort((a, b) => b.relevanceScore - a.relevanceScore);
    const filtered = reranked.filter((c) => c.rerankScore >= 0.18);
    return {
      chunks: (filtered.length > 0 ? filtered : reranked.slice(0, 2)).slice(0, topN),
      method: "gemini-cross-encoder"
    };
  } catch {
    return { chunks: candidates.slice(0, topN), method: "hybrid-rrf" };
  }
}

// server/ai/responseValidator.ts
import { z } from "zod";
var ComplianceVerdictSchema = z.enum([
  "COMPLIANT",
  "NON-COMPLIANT",
  "REQUIRES APPROVAL",
  "INSUFFICIENT EVIDENCE"
]);
var EvidenceStrengthSchema = z.enum([
  "STRONG",
  "MODERATE",
  "LIMITED",
  "INSUFFICIENT"
]);
var RawCitationSchema = z.object({
  chunkId: z.string(),
  clauseReference: z.string().min(1),
  quotedText: z.string().min(1),
  rationale: z.string().min(1)
});
var RawComplianceOutputSchema = z.object({
  verdict: ComplianceVerdictSchema,
  evidenceStrength: EvidenceStrengthSchema,
  explanation: z.string().min(10),
  citations: z.array(RawCitationSchema).default([]),
  risks: z.array(z.string()).default([]),
  recommendations: z.array(z.string()).default([]),
  missingInformation: z.array(z.string()).default([]),
  humanReviewRequired: z.boolean()
});
function validateAndGroundComplianceResponse(rawJson, retrievedChunks) {
  const parsed = RawComplianceOutputSchema.parse(rawJson);
  const chunkMap = new Map(retrievedChunks.map((c) => [c.id, c]));
  const verifiedCitations = [];
  const seenChunkIds = /* @__PURE__ */ new Set();
  for (const cite of parsed.citations) {
    const matched = chunkMap.get(cite.chunkId);
    if (!matched) {
      continue;
    }
    if (seenChunkIds.has(matched.id)) continue;
    seenChunkIds.add(matched.id);
    const normalizedChunk = matched.content.toLowerCase().replace(/\s+/g, " ");
    const normalizedQuote = cite.quotedText.toLowerCase().replace(/\s+/g, " ").trim();
    const quoteIsGrounded = normalizedQuote.length >= 12 && normalizedChunk.includes(normalizedQuote.slice(0, Math.min(40, normalizedQuote.length)));
    verifiedCitations.push({
      chunkId: matched.id,
      documentId: matched.documentId,
      documentTitle: matched.documentTitle,
      versionNumber: matched.versionNumber,
      pageNumber: matched.pageNumber,
      clauseReference: cite.clauseReference || matched.sectionTitle,
      quotedText: quoteIsGrounded ? cite.quotedText.trim() : matched.content.slice(0, 320).trim(),
      relevanceScore: matched.relevanceScore,
      rationale: cite.rationale.trim()
    });
  }
  let verdict = parsed.verdict;
  let evidenceStrength = parsed.evidenceStrength;
  let humanReviewRequired = parsed.humanReviewRequired;
  const recommendations = [...parsed.recommendations];
  const missingInformation = [...parsed.missingInformation];
  if (verifiedCitations.length === 0) {
    verdict = "INSUFFICIENT EVIDENCE";
    evidenceStrength = "INSUFFICIENT";
    humanReviewRequired = true;
    if (!recommendations.some((r) => /human|policy|compliance team/i.test(r))) {
      recommendations.push("Escalate this proposal to the Compliance team for manual policy review because no verified policy citations matched.");
    }
    if (missingInformation.length === 0) {
      missingInformation.push("No active policy clause directly covers this proposed action.");
    }
  } else if (verdict === "REQUIRES APPROVAL" || verdict === "INSUFFICIENT EVIDENCE") {
    humanReviewRequired = true;
  }
  return {
    verdict,
    evidenceStrength,
    explanation: parsed.explanation.trim(),
    citations: verifiedCitations,
    risks: parsed.risks.filter(Boolean).slice(0, 8),
    recommendations: recommendations.filter(Boolean).slice(0, 8),
    missingInformation: missingInformation.filter(Boolean).slice(0, 6),
    humanReviewRequired
  };
}

// server/ai/complianceEngine.ts
async function evaluateComplianceWithGemini(proposal, chunks) {
  if (chunks.length === 0) {
    return {
      modelUsed: "grounding-guardrail",
      result: {
        verdict: "INSUFFICIENT EVIDENCE",
        evidenceStrength: "INSUFFICIENT",
        explanation: "No active, non-expired policy passages matched this proposal in the Policy Library. Under POLICYAI grounding safeguards, a compliance verdict cannot be issued without supporting policy evidence.",
        citations: [],
        risks: ["Proceeding without verified policy coverage risks undocumented compliance violations."],
        recommendations: [
          "Escalate this proposal to the Compliance team for manual review.",
          "Confirm whether an applicable company policy document needs to be uploaded or activated."
        ],
        missingInformation: ["Applicable active company policy governing this action."],
        humanReviewRequired: true
      }
    };
  }
  if (!isGeminiConfigured()) {
    throw new Error(
      "GEMINI_API_KEY is not configured on the server. Add your API key in Settings > Secrets to run AI compliance assessments."
    );
  }
  const ai = getGeminiClient();
  const evidenceContext = chunks.map((c) => ({
    chunkId: c.id,
    documentTitle: c.documentTitle,
    versionNumber: c.versionNumber,
    pageNumber: c.pageNumber,
    sectionTitle: c.sectionTitle,
    content: c.content
  }));
  const systemInstruction = `You are POLICYAI, a strict enterprise policy compliance assessor.
You MUST evaluate the employee's proposed business action ONLY against the supplied retrieved policy evidence chunks.

CRITICAL RULES:
1. NEVER invent, assume, or cite any policy clause, document name, page number, or rule that is not explicitly present in the provided evidence chunks.
2. Every citation MUST use the exact \`chunkId\` from the provided evidence list and quote an exact verbatim substring from that chunk's \`content\`.
3. Assign exactly one verdict:
   - "COMPLIANT": The evidence explicitly permits the proposed action with all required conditions satisfied.
   - "NON-COMPLIANT": The evidence explicitly prohibits the proposed action or the proposal violates a stated requirement.
   - "REQUIRES APPROVAL": The evidence permits the action only with prior sign-off, exception review, waiver, or manager/security/legal approval.
   - "INSUFFICIENT EVIDENCE": The supplied evidence does not contain enough information to determine compliance, or policies conflict.
4. Set \`humanReviewRequired: true\` whenever the verdict is "REQUIRES APPROVAL", "INSUFFICIENT EVIDENCE", or if policy text is ambiguous or conflicting.
5. Set \`evidenceStrength\` to "STRONG", "MODERATE", "LIMITED", or "INSUFFICIENT" based purely on how directly the cited clauses govern the proposal (do not invent probability percentages).
6. Keep explanation clear, executive-ready, and directly tied to specific policy clauses.`;
  const promptPayload = JSON.stringify(
    {
      proposal: {
        title: proposal.title,
        category: proposal.category,
        proposedAction: proposal.proposedAction,
        description: proposal.description,
        additionalContext: proposal.additionalContext || ""
      },
      retrievedPolicyEvidence: evidenceContext
    },
    null,
    2
  );
  const interaction = await withRetry(
    () => ai.interactions.create({
      model: GEMINI_MODEL,
      system_instruction: systemInstruction,
      input: promptPayload,
      generation_config: { thinking_level: "low" },
      response_format: {
        type: "text",
        mime_type: "application/json",
        schema: {
          type: "object",
          properties: {
            verdict: {
              type: "string",
              enum: ["COMPLIANT", "NON-COMPLIANT", "REQUIRES APPROVAL", "INSUFFICIENT EVIDENCE"]
            },
            evidenceStrength: {
              type: "string",
              enum: ["STRONG", "MODERATE", "LIMITED", "INSUFFICIENT"]
            },
            explanation: { type: "string" },
            citations: {
              type: "array",
              items: {
                type: "object",
                properties: {
                  chunkId: { type: "string" },
                  clauseReference: { type: "string" },
                  quotedText: { type: "string" },
                  rationale: { type: "string" }
                },
                required: ["chunkId", "clauseReference", "quotedText", "rationale"]
              }
            },
            risks: { type: "array", items: { type: "string" } },
            recommendations: { type: "array", items: { type: "string" } },
            missingInformation: { type: "array", items: { type: "string" } },
            humanReviewRequired: { type: "boolean" }
          },
          required: [
            "verdict",
            "evidenceStrength",
            "explanation",
            "citations",
            "risks",
            "recommendations",
            "missingInformation",
            "humanReviewRequired"
          ]
        }
      },
      store: false
    })
  );
  const rawText = interaction.output_text?.trim();
  if (!rawText) {
    throw new Error("Gemini returned an empty response during compliance evaluation.");
  }
  let parsedJson;
  try {
    parsedJson = JSON.parse(rawText);
  } catch {
    throw new Error("Gemini returned malformed JSON during compliance evaluation.");
  }
  const verified = validateAndGroundComplianceResponse(parsedJson, chunks);
  return { result: verified, modelUsed: GEMINI_MODEL };
}

// server/rag/ragPipeline.ts
function preprocessQuery(proposal) {
  return [
    proposal.title.trim(),
    `Category: ${proposal.category.trim()}`,
    `Proposed action: ${proposal.proposedAction.trim()}`,
    proposal.description.trim(),
    proposal.additionalContext?.trim() || ""
  ].filter(Boolean).join("\n").replace(/\s{2,}/g, " ").trim();
}
async function runComplianceRagPipeline(userId, proposal, onProgress) {
  const startAll = Date.now();
  const stages = [];
  const emit = (ev) => {
    const idx = stages.findIndex((s) => s.stage === ev.stage);
    if (idx >= 0) stages[idx] = ev;
    else stages.push(ev);
    onProgress?.(ev);
  };
  const t1 = Date.now();
  emit({ stage: "query_processing", label: "Query Processing", status: "running", detail: "Validating and normalizing proposal text..." });
  const queryText = preprocessQuery(proposal);
  emit({
    stage: "query_processing",
    label: "Query Processing",
    status: "completed",
    detail: `Normalized ${queryText.split(/\s+/).length} tokens across title, category, and proposal body.`,
    durationMs: Date.now() - t1
  });
  const t2 = Date.now();
  emit({ stage: "embedding", label: "Embedding Generation", status: "running", detail: "Generating dense query embedding vector..." });
  const emb = await embedText(queryText);
  emit({
    stage: "embedding",
    label: "Embedding Generation",
    status: emb.usedFallback ? "warning" : "completed",
    detail: emb.usedFallback ? "Dense embedding unavailable; falling back to BM25 lexical retrieval." : `Generated ${emb.vector?.length ?? 0}-dim embedding with ${emb.model}.`,
    durationMs: Date.now() - t2
  });
  const t3 = Date.now();
  emit({ stage: "retrieval", label: "Hybrid Retrieval", status: "running", detail: "Searching active, non-expired policy versions..." });
  const retrieval = retrievePolicyChunks(queryText, emb.vector, {
    category: proposal.category,
    topK: 8
  });
  emit({
    stage: "retrieval",
    label: "Hybrid Retrieval",
    status: retrieval.candidates.length > 0 ? "completed" : "warning",
    detail: `Retrieved ${retrieval.candidates.length} candidate passages from ${retrieval.totalActiveChunks} active chunks${retrieval.usedDenseVectors ? " (vector + BM25 RRF)" : " (BM25 lexical)"}.`,
    durationMs: Date.now() - t3
  });
  const t4 = Date.now();
  emit({ stage: "reranking", label: "Relevance Reranking", status: "running", detail: "Reranking candidate passages for governing policy clauses..." });
  const reranked = await rerankChunks(queryText, retrieval.candidates, 5);
  emit({
    stage: "reranking",
    label: "Relevance Reranking",
    status: "completed",
    detail: `Selected top ${reranked.chunks.length} evidence passages via ${reranked.method}.`,
    durationMs: Date.now() - t4
  });
  const t5 = Date.now();
  emit({ stage: "gemini_evaluation", label: "Gemini AI Evaluation", status: "running", detail: "Evaluating proposal against verified policy evidence..." });
  const evalOut = await evaluateComplianceWithGemini(proposal, reranked.chunks);
  emit({
    stage: "gemini_evaluation",
    label: "Gemini AI Evaluation",
    status: "completed",
    detail: `Evaluated with ${evalOut.modelUsed}. Verdict: ${evalOut.result.verdict}.`,
    durationMs: Date.now() - t5
  });
  const t6 = Date.now();
  emit({ stage: "validation", label: "Citation Verification", status: "running", detail: "Verifying every cited document, page number, and quoted clause..." });
  emit({
    stage: "validation",
    label: "Citation Verification",
    status: evalOut.result.citations.length > 0 ? "completed" : "warning",
    detail: `Verified ${evalOut.result.citations.length} grounded policy citation(s). Human review: ${evalOut.result.humanReviewRequired ? "Required" : "Not required"}.`,
    durationMs: Date.now() - t6
  });
  const totalDurationMs = Date.now() - startAll;
  const runId = crypto4.randomUUID();
  db.prepare(
    `INSERT INTO pipeline_runs (id, assessment_id, user_id, query_text, stages_json, retrieved_chunks_json, duration_ms, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    runId,
    null,
    userId,
    queryText.slice(0, 1200),
    JSON.stringify(stages),
    JSON.stringify(
      reranked.chunks.map((c) => ({
        id: c.id,
        documentTitle: c.documentTitle,
        versionNumber: c.versionNumber,
        pageNumber: c.pageNumber,
        sectionTitle: c.sectionTitle,
        denseScore: c.denseScore,
        lexicalScore: c.lexicalScore,
        rerankScore: c.rerankScore,
        relevanceScore: c.relevanceScore,
        excerpt: c.content.slice(0, 220)
      }))
    ),
    totalDurationMs,
    nowIso()
  );
  return {
    runId,
    result: evalOut.result,
    retrievedChunks: reranked.chunks,
    stages,
    modelUsed: evalOut.modelUsed,
    totalDurationMs,
    usedDenseVectors: retrieval.usedDenseVectors,
    rerankMethod: reranked.method
  };
}

// server/ai/policyAssistant.ts
async function answerPolicyQuestion(question, history) {
  if (!isGeminiConfigured()) {
    throw new Error(
      "GEMINI_API_KEY is not configured on the server. Add your API key in Settings > Secrets to use the AI Policy Assistant."
    );
  }
  const lastUserMsg = [...history].reverse().find((m) => m.role === "user")?.content ?? "";
  const retrievalQuery = question.length < 45 && lastUserMsg ? `${lastUserMsg}
${question}` : question;
  const emb = await embedText(retrievalQuery);
  const retrieved = retrievePolicyChunks(retrievalQuery, emb.vector, { topK: 10 });
  const reranked = await rerankChunks(retrievalQuery, retrieved.candidates, 5);
  if (reranked.chunks.length === 0) {
    return {
      answer: "I could not find any relevant active company policy documents addressing your question. Please contact the Compliance team or verify that the relevant policy has been uploaded.",
      citations: [],
      insufficientEvidence: true
    };
  }
  const ai = getGeminiClient();
  const evidencePayload = reranked.chunks.map((c) => ({
    chunkId: c.id,
    documentTitle: c.documentTitle,
    versionNumber: c.versionNumber,
    pageNumber: c.pageNumber,
    sectionTitle: c.sectionTitle,
    content: c.content
  }));
  const recentHistory = history.slice(-6).map((m) => `${m.role === "user" ? "Employee" : "Assistant"}: ${m.content}`).join("\n");
  const interaction = await withRetry(
    () => ai.interactions.create({
      model: GEMINI_MODEL,
      system_instruction: `You are POLICYAI Assistant, an enterprise policy Q&A helper.
Answer the employee's question STRICTLY from the supplied retrieved policy evidence chunks.
RULES:
- Never fabricate company rules, thresholds, or document references.
- Cite document names and page numbers naturally in your answer (e.g., "Per the Remote Work Policy, Page 2...").
- Return \`citedChunkIds\` listing only the chunk IDs you genuinely relied upon.
- If the retrieved passages do not answer the question, set \`insufficientEvidence: true\` and clearly explain what is missing.`,
      input: JSON.stringify({
        conversationContext: recentHistory || "(New conversation)",
        question,
        retrievedEvidence: evidencePayload
      }),
      generation_config: { thinking_level: "minimal" },
      response_format: {
        type: "text",
        mime_type: "application/json",
        schema: {
          type: "object",
          properties: {
            answer: { type: "string" },
            citedChunkIds: { type: "array", items: { type: "string" } },
            insufficientEvidence: { type: "boolean" }
          },
          required: ["answer", "citedChunkIds", "insufficientEvidence"]
        }
      },
      store: false
    })
  );
  const parsed = JSON.parse(interaction.output_text?.trim() || "{}");
  const chunkMap = new Map(reranked.chunks.map((c) => [c.id, c]));
  const verifiedCitations = [];
  const usedIds = /* @__PURE__ */ new Set();
  for (const id of parsed.citedChunkIds ?? []) {
    const matched = chunkMap.get(id);
    if (!matched || usedIds.has(id)) continue;
    usedIds.add(id);
    verifiedCitations.push({
      chunkId: matched.id,
      documentId: matched.documentId,
      documentTitle: matched.documentTitle,
      versionNumber: matched.versionNumber,
      pageNumber: matched.pageNumber,
      clauseReference: matched.sectionTitle,
      quotedText: matched.content.slice(0, 380),
      relevanceScore: matched.relevanceScore
    });
  }
  const insufficient = Boolean(parsed.insufficientEvidence) || verifiedCitations.length === 0;
  return {
    answer: parsed.answer?.trim() || "I could not find sufficient evidence in the active policy documents to answer that accurately.",
    citations: verifiedCitations,
    insufficientEvidence: insufficient
  };
}

// server/services/auditService.ts
import crypto5 from "node:crypto";
function logAudit(entry) {
  try {
    db.prepare(
      `INSERT INTO audit_logs (id, user_id, user_email, action, entity_type, entity_id, details, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      crypto5.randomUUID(),
      entry.userId ?? null,
      entry.userEmail ?? null,
      entry.action,
      entry.entityType,
      entry.entityId ?? null,
      entry.details.slice(0, 1e3),
      nowIso()
    );
  } catch (err) {
    console.error("Failed to write audit log:", err);
  }
}

// server/services/notificationService.ts
import crypto6 from "node:crypto";
function createNotification(input) {
  try {
    db.prepare(
      `INSERT INTO notifications (id, user_id, title, message, type, related_type, related_id, is_read, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)`
    ).run(
      crypto6.randomUUID(),
      input.userId,
      input.title.slice(0, 140),
      input.message.slice(0, 500),
      input.type ?? "info",
      input.relatedType ?? null,
      input.relatedId ?? null,
      nowIso()
    );
  } catch (err) {
    console.error("Failed to create notification:", err);
  }
}
function notifyAllAdmins(title, message, type = "info", relatedType, relatedId) {
  const admins = db.prepare(`SELECT id FROM users WHERE role = 'admin' AND is_active = 1`).all();
  for (const admin of admins) {
    createNotification({
      userId: admin.id,
      title,
      message,
      type,
      relatedType,
      relatedId
    });
  }
}
function notifyAllActiveUsers(title, message, type = "info", relatedType, relatedId) {
  const users = db.prepare(`SELECT id FROM users WHERE is_active = 1`).all();
  for (const u of users) {
    createNotification({
      userId: u.id,
      title,
      message,
      type,
      relatedType,
      relatedId
    });
  }
}

// server/services/reportGenerator.ts
import PDFDocument from "pdfkit";
function escapeCsvCell(value) {
  const str = value === null || value === void 0 ? "" : String(value);
  const safeStr = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",\n\r]/.test(safeStr)) {
    return `"${safeStr.replace(/"/g, '""')}"`;
  }
  return safeStr;
}
function buildCsv(headers, rows) {
  const headerLine = headers.map(escapeCsvCell).join(",");
  const dataLines = rows.map((row) => row.map(escapeCsvCell).join(","));
  return [headerLine, ...dataLines].join("\r\n");
}
function generateAssessmentPdfBuffer(data) {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ size: "A4", margin: 48, bufferPages: true });
    const chunks = [];
    doc.on("data", (chunk) => chunks.push(chunk));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);
    const navy = "#0F172A";
    const indigo = "#4338CA";
    const slate = "#475569";
    const border = "#CBD5E1";
    const verdictColor = data.verdict === "COMPLIANT" ? "#15803D" : data.verdict === "NON-COMPLIANT" ? "#B91C1C" : data.verdict === "REQUIRES APPROVAL" ? "#C2410C" : "#475569";
    doc.rect(0, 0, doc.page.width, 76).fill(navy);
    doc.fillColor("#FFFFFF").font("Helvetica-Bold").fontSize(20).text("POLICYAI", 48, 22);
    doc.fillColor("#CBD5E1").font("Helvetica").fontSize(10).text("Enterprise Policy Compliance Assessment Report", 48, 46);
    doc.fillColor("#CBD5E1").font("Helvetica").fontSize(9).text(`Report ID: ${data.id.slice(0, 13).toUpperCase()}`, 360, 30, { align: "right", width: 187 });
    doc.fillColor("#94A3B8").font("Helvetica").fontSize(8).text(`Generated: ${(/* @__PURE__ */ new Date()).toISOString().slice(0, 16).replace("T", " ")} UTC`, 360, 44, { align: "right", width: 187 });
    let y = 100;
    doc.fillColor(navy).font("Helvetica-Bold").fontSize(16).text(data.title, 48, y, { width: 360 });
    doc.roundedRect(418, y - 2, 130, 30, 4).fill(verdictColor);
    doc.fillColor("#FFFFFF").font("Helvetica-Bold").fontSize(9).text(data.verdict, 418, y + 8, { width: 130, align: "center" });
    y = Math.max(doc.y + 10, y + 38);
    doc.fillColor(slate).font("Helvetica").fontSize(9).text(
      `Category: ${data.category}  |  Submitted by: ${data.submitterName} (${data.submitterDepartment})  |  Date: ${data.createdAt.slice(0, 10)}`,
      48,
      y
    );
    y += 16;
    doc.fillColor(slate).font("Helvetica").fontSize(9).text(
      `Evidence Strength: ${data.evidenceStrength}  |  Human Review Required: ${data.humanReviewRequired ? "Yes" : "No"}  |  Approval Status: ${data.approvalStatus}`,
      48,
      y
    );
    y += 22;
    doc.moveTo(48, y).lineTo(547, y).strokeColor(border).lineWidth(0.75).stroke();
    y += 14;
    const addSectionHeading = (title) => {
      if (y > 700) {
        doc.addPage();
        y = 48;
      }
      doc.fillColor(indigo).font("Helvetica-Bold").fontSize(11).text(title, 48, y);
      y = doc.y + 6;
    };
    const addBodyText = (text, color = "#1E293B") => {
      doc.fillColor(color).font("Helvetica").fontSize(9.5).text(text, 48, y, { width: 499, lineGap: 2 });
      y = doc.y + 12;
    };
    addSectionHeading("1. Proposed Business Action");
    doc.fillColor(navy).font("Helvetica-Bold").fontSize(9.5).text("Action:", 48, y);
    y = doc.y + 2;
    addBodyText(data.proposedAction);
    doc.fillColor(navy).font("Helvetica-Bold").fontSize(9.5).text("Detailed Description:", 48, y);
    y = doc.y + 2;
    addBodyText(data.description);
    if (data.additionalContext) {
      doc.fillColor(navy).font("Helvetica-Bold").fontSize(9.5).text("Additional Context:", 48, y);
      y = doc.y + 2;
      addBodyText(data.additionalContext);
    }
    addSectionHeading("2. Compliance Evaluation Summary");
    addBodyText(data.explanation);
    addSectionHeading(`3. Verified Policy Evidence (${data.evidence.length} Citation${data.evidence.length === 1 ? "" : "s"})`);
    if (data.evidence.length === 0) {
      addBodyText("No matching active policy clauses were verified for this proposal.", slate);
    } else {
      for (const item of data.evidence) {
        if (y > 670) {
          doc.addPage();
          y = 48;
        }
        doc.fillColor(navy).font("Helvetica-Bold").fontSize(9.5).text(
          `${item.documentTitle} (v${item.versionNumber}) \u2014 Page ${item.pageNumber} \u2014 ${item.clauseReference}`,
          48,
          y,
          { width: 499 }
        );
        y = doc.y + 3;
        doc.fillColor("#334155").font("Helvetica-Oblique").fontSize(9).text(`"${item.quotedText}"`, 58, y, { width: 489, lineGap: 2 });
        y = doc.y + 3;
        doc.fillColor(slate).font("Helvetica").fontSize(8.5).text(`Relevance note: ${item.rationale}`, 58, y, { width: 489 });
        y = doc.y + 10;
      }
    }
    if (data.risks.length > 0) {
      addSectionHeading("4. Potential Risks");
      for (const risk of data.risks) {
        addBodyText(`\u2022 ${risk}`);
      }
    }
    if (data.recommendations.length > 0) {
      addSectionHeading("5. Recommended Next Steps");
      for (const rec of data.recommendations) {
        addBodyText(`\u2022 ${rec}`);
      }
    }
    if (data.missingInformation.length > 0) {
      addSectionHeading("6. Missing Information / Gaps");
      for (const gap of data.missingInformation) {
        addBodyText(`\u2022 ${gap}`);
      }
    }
    if (data.approval) {
      addSectionHeading("7. Human Approval Decision");
      addBodyText(
        `Decision: ${data.approval.status}
Reviewer: ${data.approval.reviewerName || "Pending assignment"}
Decided At: ${data.approval.decidedAt || "Pending"}
Comments: ${data.approval.reviewerComments || "None provided."}`
      );
    }
    const pageCount = doc.bufferedPageRange().count;
    for (let i = 0; i < pageCount; i++) {
      doc.switchToPage(i);
      doc.fillColor("#94A3B8").font("Helvetica").fontSize(8).text(
        `POLICYAI Compliance Report  \xB7  AI guidance does not constitute formal legal approval  \xB7  Page ${i + 1} of ${pageCount}`,
        48,
        doc.page.height - 32,
        { width: 499, align: "center" }
      );
    }
    doc.end();
  });
}
function generateSummaryTablePdfBuffer(reportTitle, subtitle, headers, rows) {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ size: "A4", layout: "landscape", margin: 40, bufferPages: true });
    const chunks = [];
    doc.on("data", (c) => chunks.push(c));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);
    doc.rect(0, 0, doc.page.width, 62).fill("#0F172A");
    doc.fillColor("#FFFFFF").font("Helvetica-Bold").fontSize(17).text("POLICYAI", 40, 16);
    doc.fillColor("#CBD5E1").font("Helvetica").fontSize(9.5).text(`${reportTitle} \u2014 ${subtitle}`, 40, 38);
    const usableWidth = doc.page.width - 80;
    const colWidth = usableWidth / headers.length;
    let y = 80;
    const drawHeader = () => {
      doc.rect(40, y, usableWidth, 22).fill("#E2E8F0");
      headers.forEach((h, i) => {
        doc.fillColor("#0F172A").font("Helvetica-Bold").fontSize(8).text(h, 44 + i * colWidth, y + 7, { width: colWidth - 8, ellipsis: true });
      });
      y += 22;
    };
    drawHeader();
    for (let r = 0; r < rows.length; r++) {
      if (y > doc.page.height - 56) {
        doc.addPage();
        y = 40;
        drawHeader();
      }
      if (r % 2 === 1) {
        doc.rect(40, y, usableWidth, 20).fill("#F8FAFC");
      }
      rows[r].forEach((val, i) => {
        doc.fillColor("#1E293B").font("Helvetica").fontSize(7.5).text(String(val ?? ""), 44 + i * colWidth, y + 6, { width: colWidth - 8, ellipsis: true });
      });
      y += 20;
    }
    doc.end();
  });
}

// server.ts
initializeDatabase();
var app = express();
var PORT = Number(process.env.PORT || 3e3);
app.use(express.json({ limit: "2mb" }));
var upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 15 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const extOk = file.originalname.toLowerCase().endsWith(".pdf");
    const mimeOk = file.mimetype === "application/pdf" || file.mimetype === "application/octet-stream";
    if (!extOk || !mimeOk) {
      cb(new Error("Only valid PDF documents (.pdf) are allowed."));
      return;
    }
    cb(null, true);
  }
});
function formatZodError(err) {
  return err.issues.map((i) => `${i.path.join(".") || "input"}: ${i.message}`).join("; ");
}
function getClientError(err) {
  if (err instanceof z2.ZodError) {
    return { status: 400, message: formatZodError(err) };
  }
  const msg = err instanceof Error ? err.message : "An unexpected server error occurred.";
  if (/GEMINI_API_KEY/i.test(msg)) return { status: 503, message: msg };
  if (/API_KEY_INVALID|PERMISSION_DENIED/i.test(msg)) {
    return { status: 502, message: "Gemini API authentication failed. Please verify the API key in Settings > Secrets." };
  }
  if (/RESOURCE_EXHAUSTED|429/i.test(msg)) {
    return { status: 429, message: "AI service rate limit reached. Please wait a moment and try again." };
  }
  return { status: 500, message: msg };
}
app.get("/api/health", (_req, res) => {
  res.json({ status: "ok", hasAdmin: hasAdminAccount(), aiConfigured: isGeminiConfigured() });
});
app.get("/api/auth/status", (_req, res) => {
  res.json({
    hasAdmin: hasAdminAccount(),
    adminSetupCodeRequired: Boolean(process.env.ADMIN_SETUP_CODE?.trim()),
    aiConfigured: isGeminiConfigured()
  });
});
var RegisterSchema = z2.object({
  email: z2.string().trim().email("Enter a valid work email address").max(180),
  fullName: z2.string().trim().min(2, "Full name is required").max(120),
  department: z2.string().trim().min(2).max(80).default("General"),
  jobTitle: z2.string().trim().min(2).max(80).default("Employee"),
  password: z2.string().min(8, "Password must be at least 8 characters").max(128)
});
var SetupAdminSchema = RegisterSchema.extend({
  setupCode: z2.string().optional()
});
app.post("/api/auth/setup-admin", (req, res) => {
  try {
    if (hasAdminAccount()) {
      res.status(409).json({ error: "An administrator account has already been configured." });
      return;
    }
    const body = SetupAdminSchema.parse(req.body);
    const requiredCode = process.env.ADMIN_SETUP_CODE?.trim();
    if (requiredCode && body.setupCode?.trim() !== requiredCode) {
      res.status(403).json({ error: "Invalid administrator setup code." });
      return;
    }
    const email = body.email.toLowerCase();
    const existing = db.prepare(`SELECT id FROM users WHERE email = ?`).get(email);
    if (existing) {
      res.status(409).json({ error: "An account with this email already exists." });
      return;
    }
    const userId = crypto7.randomUUID();
    const now = nowIso();
    const passwordHash = hashPassword(body.password);
    db.prepare(
      `INSERT INTO users (id, email, full_name, department, job_title, role, password_hash, is_active, created_at, last_login_at)
       VALUES (?, ?, ?, ?, ?, 'admin', ?, 1, ?, ?)`
    ).run(userId, email, body.fullName, body.department || "Compliance", body.jobTitle || "Compliance Administrator", passwordHash, now, now);
    const session = createSession(userId);
    const user = db.prepare(`SELECT id, email, full_name, department, job_title, role, is_active, created_at, last_login_at FROM users WHERE id = ?`).get(userId);
    logAudit({
      userId,
      userEmail: email,
      action: "ADMIN_BOOTSTRAP",
      entityType: "user",
      entityId: userId,
      details: "Initial administrator account claimed and created."
    });
    res.status(201).json({ token: session.token, expiresAt: session.expiresAt, user: sanitizeUser(user) });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
app.post("/api/auth/register", (req, res) => {
  try {
    const body = RegisterSchema.parse(req.body);
    const email = body.email.toLowerCase();
    const existing = db.prepare(`SELECT id FROM users WHERE email = ?`).get(email);
    if (existing) {
      res.status(409).json({ error: "An account with this email address already exists." });
      return;
    }
    const userId = crypto7.randomUUID();
    const now = nowIso();
    const passwordHash = hashPassword(body.password);
    db.prepare(
      `INSERT INTO users (id, email, full_name, department, job_title, role, password_hash, is_active, created_at, last_login_at)
       VALUES (?, ?, ?, ?, ?, 'employee', ?, 1, ?, ?)`
    ).run(userId, email, body.fullName, body.department, body.jobTitle, passwordHash, now, now);
    const session = createSession(userId);
    const user = db.prepare(`SELECT id, email, full_name, department, job_title, role, is_active, created_at, last_login_at FROM users WHERE id = ?`).get(userId);
    logAudit({
      userId,
      userEmail: email,
      action: "USER_REGISTER",
      entityType: "user",
      entityId: userId,
      details: `New employee account registered (${body.department}).`
    });
    notifyAllAdmins(
      "New Employee Registration",
      `${body.fullName} (${email}) joined from ${body.department}.`,
      "info",
      "user",
      userId
    );
    res.status(201).json({ token: session.token, expiresAt: session.expiresAt, user: sanitizeUser(user) });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
var LoginSchema = z2.object({
  email: z2.string().trim().email("Enter a valid email address"),
  password: z2.string().min(1, "Password is required")
});
app.post("/api/auth/login", (req, res) => {
  try {
    const body = LoginSchema.parse(req.body);
    const email = body.email.toLowerCase();
    const row = db.prepare(
      `SELECT id, email, full_name, department, job_title, role, password_hash, is_active, created_at, last_login_at
       FROM users WHERE email = ?`
    ).get(email);
    if (!row || !verifyPassword(body.password, row.password_hash)) {
      res.status(401).json({ error: "Invalid email or password." });
      return;
    }
    if (!row.is_active) {
      res.status(403).json({ error: "This account has been deactivated. Contact your administrator." });
      return;
    }
    const now = nowIso();
    db.prepare(`UPDATE users SET last_login_at = ? WHERE id = ?`).run(now, row.id);
    const session = createSession(row.id);
    logAudit({
      userId: row.id,
      userEmail: row.email,
      action: "USER_LOGIN",
      entityType: "user",
      entityId: row.id,
      details: "Successful sign-in."
    });
    res.json({
      token: session.token,
      expiresAt: session.expiresAt,
      user: sanitizeUser({ ...row, last_login_at: now })
    });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
app.post("/api/auth/logout", requireAuth, (req, res) => {
  if (req.sessionTokenHash) revokeSession(req.sessionTokenHash);
  if (req.user) {
    logAudit({
      userId: req.user.id,
      userEmail: req.user.email,
      action: "USER_LOGOUT",
      entityType: "user",
      entityId: req.user.id,
      details: "User signed out."
    });
  }
  res.json({ success: true });
});
app.get("/api/auth/me", requireAuth, (req, res) => {
  res.json({ user: req.user });
});
app.post("/api/auth/forgot-password", (req, res) => {
  try {
    const { email } = z2.object({ email: z2.string().trim().email() }).parse(req.body);
    const user = db.prepare(`SELECT id, email FROM users WHERE email = ? AND is_active = 1`).get(email.toLowerCase());
    if (!user) {
      res.json({
        message: "If an active account matches that email, a reset request has been recorded. Contact your administrator if you need immediate access.",
        emailConfigured: false
      });
      return;
    }
    const rawToken = crypto7.randomBytes(20).toString("hex");
    const tokenHash = hashToken(rawToken);
    const now = nowIso();
    const expiresAt = new Date(Date.now() + 30 * 60 * 1e3).toISOString();
    db.prepare(
      `INSERT INTO password_resets (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`
    ).run(crypto7.randomUUID(), user.id, tokenHash, expiresAt, now);
    notifyAllAdmins(
      "Password Reset Requested",
      `User ${user.email} requested a password reset token.`,
      "warning",
      "user",
      user.id
    );
    logAudit({
      userId: user.id,
      userEmail: user.email,
      action: "PASSWORD_RESET_REQUEST",
      entityType: "user",
      entityId: user.id,
      details: "Single-use password reset token generated (30-minute expiry)."
    });
    res.json({
      message: "Outbound email is not configured in this environment. Use the single-use verification code below within 30 minutes to reset your password.",
      emailConfigured: false,
      resetToken: rawToken,
      expiresAt
    });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
app.post("/api/auth/reset-password", (req, res) => {
  try {
    const body = z2.object({
      token: z2.string().trim().min(10),
      newPassword: z2.string().min(8).max(128)
    }).parse(req.body);
    const tokenHash = hashToken(body.token);
    const now = nowIso();
    const row = db.prepare(
      `SELECT pr.id, pr.user_id, pr.expires_at, pr.used_at, u.email
       FROM password_resets pr
       INNER JOIN users u ON u.id = pr.user_id
       WHERE pr.token_hash = ?`
    ).get(tokenHash);
    if (!row || row.used_at || row.expires_at < now) {
      res.status(400).json({ error: "This reset code is invalid or expired." });
      return;
    }
    const newHash = hashPassword(body.newPassword);
    db.prepare(`UPDATE users SET password_hash = ? WHERE id = ?`).run(newHash, row.user_id);
    db.prepare(`UPDATE password_resets SET used_at = ? WHERE id = ?`).run(now, row.id);
    revokeAllUserSessions(row.user_id);
    logAudit({
      userId: row.user_id,
      userEmail: row.email,
      action: "PASSWORD_RESET_COMPLETE",
      entityType: "user",
      entityId: row.user_id,
      details: "Password reset completed; previous sessions revoked."
    });
    res.json({ success: true, message: "Password updated successfully. You may now sign in." });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
app.patch("/api/profile", requireAuth, (req, res) => {
  try {
    const body = z2.object({
      fullName: z2.string().trim().min(2).max(120),
      department: z2.string().trim().min(2).max(80),
      jobTitle: z2.string().trim().min(2).max(80)
    }).parse(req.body);
    db.prepare(`UPDATE users SET full_name = ?, department = ?, job_title = ? WHERE id = ?`).run(
      body.fullName,
      body.department,
      body.jobTitle,
      req.user.id
    );
    const updated = db.prepare(`SELECT id, email, full_name, department, job_title, role, is_active, created_at, last_login_at FROM users WHERE id = ?`).get(req.user.id);
    logAudit({
      userId: req.user.id,
      userEmail: req.user.email,
      action: "PROFILE_UPDATE",
      entityType: "user",
      entityId: req.user.id,
      details: `Updated profile (${body.fullName}, ${body.department}).`
    });
    res.json({ user: sanitizeUser(updated) });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
app.post("/api/profile/change-password", requireAuth, (req, res) => {
  try {
    const body = z2.object({
      currentPassword: z2.string().min(1),
      newPassword: z2.string().min(8).max(128)
    }).parse(req.body);
    const row = db.prepare(`SELECT password_hash FROM users WHERE id = ?`).get(req.user.id);
    if (!verifyPassword(body.currentPassword, row.password_hash)) {
      res.status(400).json({ error: "Current password is incorrect." });
      return;
    }
    db.prepare(`UPDATE users SET password_hash = ? WHERE id = ?`).run(hashPassword(body.newPassword), req.user.id);
    logAudit({
      userId: req.user.id,
      userEmail: req.user.email,
      action: "PASSWORD_CHANGE",
      entityType: "user",
      entityId: req.user.id,
      details: "Account password changed."
    });
    res.json({ success: true });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
app.get("/api/dashboard/stats", requireAuth, (req, res) => {
  try {
    const isAdmin = req.user.role === "admin";
    const userId = req.user.id;
    const whereScope = isAdmin ? "1=1" : "user_id = ?";
    const scopeParams = isAdmin ? [] : [userId];
    const totals = db.prepare(
      `SELECT
        COUNT(*) as total,
        SUM(CASE WHEN verdict = 'COMPLIANT' THEN 1 ELSE 0 END) as compliant,
        SUM(CASE WHEN verdict = 'NON-COMPLIANT' THEN 1 ELSE 0 END) as nonCompliant,
        SUM(CASE WHEN verdict = 'REQUIRES APPROVAL' THEN 1 ELSE 0 END) as requiresApproval,
        SUM(CASE WHEN verdict = 'INSUFFICIENT EVIDENCE' THEN 1 ELSE 0 END) as insufficientEvidence,
        SUM(CASE WHEN approval_status = 'PENDING' THEN 1 ELSE 0 END) as pendingApprovals
       FROM assessments
       WHERE ${whereScope}`
    ).get(...scopeParams);
    const docCount = db.prepare(`SELECT COUNT(*) as cnt FROM policy_documents WHERE status = 'active'`).get().cnt;
    const employeeCount = db.prepare(`SELECT COUNT(*) as cnt FROM users WHERE is_active = 1`).get().cnt;
    const chunkCount = db.prepare(
      `SELECT COUNT(*) as cnt FROM policy_chunks c
         INNER JOIN policy_versions v ON v.id = c.version_id
         INNER JOIN policy_documents d ON d.id = c.document_id
         WHERE d.status = 'active' AND v.is_active = 1`
    ).get().cnt;
    const recentAssessments = db.prepare(
      `SELECT a.id, a.title, a.category, a.verdict, a.approval_status, a.evidence_strength, a.created_at, u.full_name as user_name
       FROM assessments a
       INNER JOIN users u ON u.id = a.user_id
       WHERE ${isAdmin ? "1=1" : "a.user_id = ?"}
       ORDER BY a.created_at DESC
       LIMIT 8`
    ).all(...scopeParams);
    const byCategory = db.prepare(
      `SELECT category,
        COUNT(*) as total,
        SUM(CASE WHEN verdict = 'COMPLIANT' THEN 1 ELSE 0 END) as compliant,
        SUM(CASE WHEN verdict = 'NON-COMPLIANT' THEN 1 ELSE 0 END) as nonCompliant,
        SUM(CASE WHEN verdict = 'REQUIRES APPROVAL' THEN 1 ELSE 0 END) as requiresApproval
       FROM assessments
       WHERE ${whereScope}
       GROUP BY category
       ORDER BY total DESC`
    ).all(...scopeParams);
    const trendRows = db.prepare(
      `SELECT substr(created_at, 1, 10) as date,
        COUNT(*) as total,
        SUM(CASE WHEN verdict = 'COMPLIANT' THEN 1 ELSE 0 END) as compliant,
        SUM(CASE WHEN verdict = 'NON-COMPLIANT' THEN 1 ELSE 0 END) as nonCompliant,
        SUM(CASE WHEN verdict = 'REQUIRES APPROVAL' THEN 1 ELSE 0 END) as requiresApproval
       FROM assessments
       WHERE ${whereScope}
       GROUP BY substr(created_at, 1, 10)
       ORDER BY date ASC
       LIMIT 30`
    ).all(...scopeParams);
    res.json({
      totals: {
        total: Number(totals.total ?? 0),
        compliant: Number(totals.compliant ?? 0),
        nonCompliant: Number(totals.nonCompliant ?? 0),
        requiresApproval: Number(totals.requiresApproval ?? 0),
        insufficientEvidence: Number(totals.insufficientEvidence ?? 0),
        pendingApprovals: Number(totals.pendingApprovals ?? 0),
        policyDocuments: docCount,
        activeChunks: chunkCount,
        employees: employeeCount
      },
      recentAssessments,
      byCategory,
      trend: trendRows
    });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
app.get("/api/analytics", requireAuth, requireAdmin, (req, res) => {
  try {
    const startDate = typeof req.query.startDate === "string" && req.query.startDate ? req.query.startDate : "1970-01-01";
    const endDate = typeof req.query.endDate === "string" && req.query.endDate ? `${req.query.endDate}T23:59:59.999Z` : "2999-12-31T23:59:59.999Z";
    const category = typeof req.query.category === "string" && req.query.category !== "ALL" ? req.query.category : null;
    const clauses = ["created_at >= ?", "created_at <= ?"];
    const params = [startDate, endDate];
    if (category) {
      clauses.push("category = ?");
      params.push(category);
    }
    const whereSql = clauses.join(" AND ");
    const distribution = db.prepare(
      `SELECT verdict as name, COUNT(*) as value FROM assessments WHERE ${whereSql} GROUP BY verdict`
    ).all(...params);
    const monthlyTrend = db.prepare(
      `SELECT substr(created_at, 1, 7) as month,
        COUNT(*) as total,
        SUM(CASE WHEN verdict = 'COMPLIANT' THEN 1 ELSE 0 END) as compliant,
        SUM(CASE WHEN verdict = 'NON-COMPLIANT' THEN 1 ELSE 0 END) as nonCompliant,
        SUM(CASE WHEN verdict = 'REQUIRES APPROVAL' THEN 1 ELSE 0 END) as requiresApproval
       FROM assessments WHERE ${whereSql}
       GROUP BY substr(created_at, 1, 7) ORDER BY month ASC`
    ).all(...params);
    const dailyActivity = db.prepare(
      `SELECT substr(created_at, 1, 10) as day, COUNT(*) as count
       FROM assessments WHERE ${whereSql}
       GROUP BY substr(created_at, 1, 10) ORDER BY day ASC LIMIT 45`
    ).all(...params);
    const byCategory = db.prepare(
      `SELECT category,
        COUNT(*) as total,
        SUM(CASE WHEN verdict = 'COMPLIANT' THEN 1 ELSE 0 END) as compliant,
        SUM(CASE WHEN verdict = 'NON-COMPLIANT' THEN 1 ELSE 0 END) as nonCompliant,
        SUM(CASE WHEN verdict = 'REQUIRES APPROVAL' THEN 1 ELSE 0 END) as requiresApproval,
        SUM(CASE WHEN verdict = 'INSUFFICIENT EVIDENCE' THEN 1 ELSE 0 END) as insufficient
       FROM assessments WHERE ${whereSql}
       GROUP BY category ORDER BY total DESC`
    ).all(...params);
    const statusDist = db.prepare(
      `SELECT approval_status as name, COUNT(*) as value FROM assessments WHERE ${whereSql} GROUP BY approval_status`
    ).all(...params);
    const approvalTrends = db.prepare(
      `SELECT substr(created_at, 1, 10) as date,
        SUM(CASE WHEN status = 'PENDING' THEN 1 ELSE 0 END) as pending,
        SUM(CASE WHEN status = 'APPROVED' THEN 1 ELSE 0 END) as approved,
        SUM(CASE WHEN status = 'REJECTED' THEN 1 ELSE 0 END) as rejected
       FROM approval_requests
       WHERE created_at >= ? AND created_at <= ?
       GROUP BY substr(created_at, 1, 10) ORDER BY date ASC LIMIT 30`
    ).all(startDate, endDate);
    res.json({
      distribution,
      monthlyTrend,
      dailyActivity,
      byCategory,
      statusDist,
      approvalTrends
    });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
var AssessmentRequestSchema = z2.object({
  title: z2.string().trim().min(4, "Assessment title must be at least 4 characters").max(160),
  category: z2.string().trim().min(2).max(80),
  proposedAction: z2.string().trim().min(8, "Describe the proposed action clearly").max(500),
  description: z2.string().trim().min(15, "Provide a detailed description (at least 15 characters)").max(4e3),
  additionalContext: z2.string().trim().max(2e3).optional().default("")
});
app.post("/api/assessments/run", requireAuth, async (req, res) => {
  const wantsStream = req.headers.accept?.includes("text/event-stream");
  let proposal;
  try {
    proposal = AssessmentRequestSchema.parse(req.body);
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
    return;
  }
  if (wantsStream) {
    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();
  }
  const sendEvent = (event, data) => {
    if (wantsStream && !res.writableEnded) {
      res.write(`event: ${event}
data: ${JSON.stringify(data)}

`);
    }
  };
  try {
    logAudit({
      userId: req.user.id,
      userEmail: req.user.email,
      action: "ASSESSMENT_SUBMIT",
      entityType: "assessment",
      details: `Submitted proposal "${proposal.title}" (${proposal.category}).`
    });
    const pipelineOut = await runComplianceRagPipeline(
      req.user.id,
      proposal,
      (stageEvent) => {
        sendEvent("stage", stageEvent);
      }
    );
    const assessmentId = crypto7.randomUUID();
    const now = nowIso();
    const approvalStatus = pipelineOut.result.verdict === "REQUIRES APPROVAL" ? "PENDING" : "NOT_REQUIRED";
    db.prepare(
      `INSERT INTO assessments (
        id, user_id, title, category, proposed_action, description, additional_context,
        verdict, evidence_strength, explanation, risks_json, recommendations_json, missing_info_json,
        human_review_required, approval_status, model_used, pipeline_meta_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      assessmentId,
      req.user.id,
      proposal.title,
      proposal.category,
      proposal.proposedAction,
      proposal.description,
      proposal.additionalContext || "",
      pipelineOut.result.verdict,
      pipelineOut.result.evidenceStrength,
      pipelineOut.result.explanation,
      JSON.stringify(pipelineOut.result.risks),
      JSON.stringify(pipelineOut.result.recommendations),
      JSON.stringify(pipelineOut.result.missingInformation),
      pipelineOut.result.humanReviewRequired ? 1 : 0,
      approvalStatus,
      pipelineOut.modelUsed,
      JSON.stringify({
        runId: pipelineOut.runId,
        durationMs: pipelineOut.totalDurationMs,
        usedDenseVectors: pipelineOut.usedDenseVectors,
        rerankMethod: pipelineOut.rerankMethod,
        stages: pipelineOut.stages
      }),
      now,
      now
    );
    db.prepare(`UPDATE pipeline_runs SET assessment_id = ? WHERE id = ?`).run(assessmentId, pipelineOut.runId);
    const insertEv = db.prepare(
      `INSERT INTO assessment_evidence (
        id, assessment_id, chunk_id, document_id, document_title, version_number,
        page_number, clause_reference, quoted_text, relevance_score, rationale
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    for (const cite of pipelineOut.result.citations) {
      insertEv.run(
        crypto7.randomUUID(),
        assessmentId,
        cite.chunkId,
        cite.documentId,
        cite.documentTitle,
        cite.versionNumber,
        cite.pageNumber,
        cite.clauseReference,
        cite.quotedText,
        cite.relevanceScore,
        cite.rationale
      );
    }
    if (approvalStatus === "PENDING") {
      const approvalId = crypto7.randomUUID();
      db.prepare(
        `INSERT INTO approval_requests (id, assessment_id, requested_by, status, created_at, updated_at)
         VALUES (?, ?, ?, 'PENDING', ?, ?)`
      ).run(approvalId, assessmentId, req.user.id, now, now);
      notifyAllAdmins(
        "Approval Required",
        `${req.user.full_name} submitted "${proposal.title}" \u2014 AI verdict: REQUIRES APPROVAL.`,
        "warning",
        "approval",
        approvalId
      );
      logAudit({
        userId: req.user.id,
        userEmail: req.user.email,
        action: "APPROVAL_REQUESTED",
        entityType: "approval",
        entityId: approvalId,
        details: `Created pending approval request for assessment "${proposal.title}".`
      });
    }
    createNotification({
      userId: req.user.id,
      title: "Assessment Completed",
      message: `"${proposal.title}" evaluated as ${pipelineOut.result.verdict}.`,
      type: pipelineOut.result.verdict === "COMPLIANT" ? "success" : pipelineOut.result.verdict === "NON-COMPLIANT" ? "error" : "warning",
      relatedType: "assessment",
      relatedId: assessmentId
    });
    logAudit({
      userId: req.user.id,
      userEmail: req.user.email,
      action: "ASSESSMENT_RESULT",
      entityType: "assessment",
      entityId: assessmentId,
      details: `Verdict: ${pipelineOut.result.verdict} (${pipelineOut.result.citations.length} verified citation(s)).`
    });
    const payload = {
      id: assessmentId,
      ...proposal,
      verdict: pipelineOut.result.verdict,
      evidenceStrength: pipelineOut.result.evidenceStrength,
      explanation: pipelineOut.result.explanation,
      citations: pipelineOut.result.citations,
      risks: pipelineOut.result.risks,
      recommendations: pipelineOut.result.recommendations,
      missingInformation: pipelineOut.result.missingInformation,
      humanReviewRequired: pipelineOut.result.humanReviewRequired,
      approvalStatus,
      modelUsed: pipelineOut.modelUsed,
      pipelineMeta: {
        runId: pipelineOut.runId,
        durationMs: pipelineOut.totalDurationMs,
        usedDenseVectors: pipelineOut.usedDenseVectors,
        rerankMethod: pipelineOut.rerankMethod,
        stages: pipelineOut.stages
      },
      createdAt: now
    };
    if (wantsStream) {
      sendEvent("result", payload);
      res.end();
    } else {
      res.status(201).json(payload);
    }
  } catch (err) {
    const e = getClientError(err);
    if (wantsStream) {
      sendEvent("error", { error: e.message });
      res.end();
    } else {
      res.status(e.status).json({ error: e.message });
    }
  }
});
app.get("/api/assessments", requireAuth, (req, res) => {
  try {
    const isAdmin = req.user.role === "admin";
    const search = typeof req.query.search === "string" ? req.query.search.trim().toLowerCase() : "";
    const verdict = typeof req.query.verdict === "string" && req.query.verdict !== "ALL" ? req.query.verdict : null;
    const category = typeof req.query.category === "string" && req.query.category !== "ALL" ? req.query.category : null;
    const userFilter = isAdmin && typeof req.query.userId === "string" && req.query.userId !== "ALL" ? req.query.userId : null;
    const startDate = typeof req.query.startDate === "string" && req.query.startDate ? req.query.startDate : null;
    const endDate = typeof req.query.endDate === "string" && req.query.endDate ? `${req.query.endDate}T23:59:59.999Z` : null;
    const clauses = [];
    const params = [];
    if (!isAdmin) {
      clauses.push("a.user_id = ?");
      params.push(req.user.id);
    } else if (userFilter) {
      clauses.push("a.user_id = ?");
      params.push(userFilter);
    }
    if (verdict) {
      clauses.push("a.verdict = ?");
      params.push(verdict);
    }
    if (category) {
      clauses.push("a.category = ?");
      params.push(category);
    }
    if (search) {
      clauses.push("(LOWER(a.title) LIKE ? OR LOWER(a.proposed_action) LIKE ?)");
      params.push(`%${search}%`, `%${search}%`);
    }
    if (startDate) {
      clauses.push("a.created_at >= ?");
      params.push(startDate);
    }
    if (endDate) {
      clauses.push("a.created_at <= ?");
      params.push(endDate);
    }
    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const rows = db.prepare(
      `SELECT a.id, a.user_id, a.title, a.category, a.proposed_action, a.verdict, a.evidence_strength,
              a.human_review_required, a.approval_status, a.created_at, a.updated_at,
              u.full_name as user_name, u.email as user_email, u.department as user_department,
              (SELECT COUNT(*) FROM assessment_evidence ae WHERE ae.assessment_id = a.id) as citation_count
       FROM assessments a
       INNER JOIN users u ON u.id = a.user_id
       ${whereSql}
       ORDER BY a.created_at DESC
       LIMIT 200`
    ).all(...params);
    res.json({ assessments: rows });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
function loadFullAssessment(assessmentId) {
  const row = db.prepare(
    `SELECT a.*, u.full_name as submitter_name, u.email as submitter_email, u.department as submitter_department
     FROM assessments a
     INNER JOIN users u ON u.id = a.user_id
     WHERE a.id = ?`
  ).get(assessmentId);
  if (!row) return null;
  const evidence = db.prepare(
    `SELECT id, chunk_id, document_id, document_title, version_number, page_number, clause_reference, quoted_text, relevance_score, rationale
     FROM assessment_evidence WHERE assessment_id = ? ORDER BY relevance_score DESC`
  ).all(assessmentId);
  const approval = db.prepare(
    `SELECT ar.id, ar.status, ar.reviewer_comments, ar.decided_at, ar.created_at, u.full_name as reviewer_name
     FROM approval_requests ar
     LEFT JOIN users u ON u.id = ar.reviewer_id
     WHERE ar.assessment_id = ?`
  ).get(assessmentId);
  return {
    id: String(row.id),
    userId: String(row.user_id),
    title: String(row.title),
    category: String(row.category),
    proposedAction: String(row.proposed_action),
    description: String(row.description),
    additionalContext: String(row.additional_context || ""),
    verdict: String(row.verdict),
    evidenceStrength: String(row.evidence_strength),
    explanation: String(row.explanation),
    risks: JSON.parse(String(row.risks_json || "[]")),
    recommendations: JSON.parse(String(row.recommendations_json || "[]")),
    missingInformation: JSON.parse(String(row.missing_info_json || "[]")),
    humanReviewRequired: Boolean(row.human_review_required),
    approvalStatus: String(row.approval_status),
    modelUsed: String(row.model_used || ""),
    pipelineMeta: JSON.parse(String(row.pipeline_meta_json || "{}")),
    submitterName: String(row.submitter_name),
    submitterEmail: String(row.submitter_email),
    submitterDepartment: String(row.submitter_department),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
    citations: evidence.map((ev) => ({
      id: String(ev.id),
      chunkId: ev.chunk_id ? String(ev.chunk_id) : "",
      documentId: String(ev.document_id),
      documentTitle: String(ev.document_title),
      versionNumber: String(ev.version_number),
      pageNumber: Number(ev.page_number),
      clauseReference: String(ev.clause_reference),
      quotedText: String(ev.quoted_text),
      relevanceScore: Number(ev.relevance_score),
      rationale: String(ev.rationale)
    })),
    approval: approval ? {
      id: String(approval.id),
      status: String(approval.status),
      reviewerComments: String(approval.reviewer_comments || ""),
      decidedAt: approval.decided_at ? String(approval.decided_at) : null,
      reviewerName: approval.reviewer_name ? String(approval.reviewer_name) : null
    } : null
  };
}
app.get("/api/assessments/:id", requireAuth, (req, res) => {
  const full = loadFullAssessment(String(req.params.id));
  if (!full) {
    res.status(404).json({ error: "Assessment not found." });
    return;
  }
  if (req.user.role !== "admin" && full.userId !== req.user.id) {
    res.status(403).json({ error: "Access denied to this assessment." });
    return;
  }
  res.json(full);
});
app.get("/api/assessments/:id/pdf", requireAuth, async (req, res) => {
  try {
    const full = loadFullAssessment(String(req.params.id));
    if (!full) {
      res.status(404).json({ error: "Assessment not found." });
      return;
    }
    if (req.user.role !== "admin" && full.userId !== req.user.id) {
      res.status(403).json({ error: "Access denied to this report." });
      return;
    }
    const buffer = await generateAssessmentPdfBuffer({
      ...full,
      evidence: full.citations
    });
    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `attachment; filename="POLICYAI-Report-${full.id.slice(0, 8)}.pdf"`);
    res.send(buffer);
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
app.post("/api/assessments/:id/feedback", requireAuth, (req, res) => {
  try {
    const body = z2.object({
      rating: z2.enum(["HELPFUL", "NOT_HELPFUL"]),
      issueType: z2.enum(["NONE", "INCORRECT_VERDICT", "MISSING_EVIDENCE", "OUTDATED_POLICY", "UNCLEAR_EXPLANATION"]).default("NONE"),
      comments: z2.string().trim().max(1500).default("")
    }).parse(req.body);
    const assessment = db.prepare(`SELECT id, user_id, title FROM assessments WHERE id = ?`).get(String(req.params.id));
    if (!assessment) {
      res.status(404).json({ error: "Assessment not found." });
      return;
    }
    if (req.user.role !== "admin" && assessment.user_id !== req.user.id) {
      res.status(403).json({ error: "Cannot submit feedback on another user assessment." });
      return;
    }
    const fbId = crypto7.randomUUID();
    db.prepare(
      `INSERT INTO feedback (id, assessment_id, user_id, rating, issue_type, comments, review_status, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 'OPEN', ?)`
    ).run(fbId, assessment.id, req.user.id, body.rating, body.issueType, body.comments, nowIso());
    if (body.rating === "NOT_HELPFUL" || body.issueType !== "NONE") {
      notifyAllAdmins(
        "Assessment Feedback Reported",
        `${req.user.full_name} flagged "${assessment.title}" (${body.issueType}).`,
        "warning",
        "feedback",
        fbId
      );
    }
    logAudit({
      userId: req.user.id,
      userEmail: req.user.email,
      action: "FEEDBACK_SUBMIT",
      entityType: "feedback",
      entityId: fbId,
      details: `Rating: ${body.rating}, Issue: ${body.issueType} on "${assessment.title}".`
    });
    res.status(201).json({ id: fbId, success: true });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
app.get("/api/policies", requireAuth, (req, res) => {
  try {
    const search = typeof req.query.search === "string" ? req.query.search.trim().toLowerCase() : "";
    const category = typeof req.query.category === "string" && req.query.category !== "ALL" ? req.query.category : null;
    const clauses = [];
    const params = [];
    if (category) {
      clauses.push("d.category = ?");
      params.push(category);
    }
    if (search) {
      clauses.push("(LOWER(d.title) LIKE ? OR LOWER(d.description) LIKE ?)");
      params.push(`%${search}%`, `%${search}%`);
    }
    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const rows = db.prepare(
      `SELECT d.id, d.title, d.category, d.description, d.status, d.current_version_id, d.created_at, d.updated_at,
              v.version_number, v.file_name, v.page_count, v.chunk_count, v.effective_date, v.expiry_date,
              v.processing_status, v.content_sha256, v.change_summary,
              (SELECT COUNT(*) FROM policy_versions pv WHERE pv.document_id = d.id) as version_count
       FROM policy_documents d
       LEFT JOIN policy_versions v ON v.id = d.current_version_id
       ${whereSql}
       ORDER BY d.updated_at DESC`
    ).all(...params);
    const today = (/* @__PURE__ */ new Date()).toISOString().slice(0, 10);
    const documents = rows.map((r) => ({
      ...r,
      is_currently_effective: r.status === "active" && r.effective_date ? isPolicyVersionEffective(String(r.effective_date), r.expiry_date ? String(r.expiry_date) : null, today) : false,
      is_expired: Boolean(r.expiry_date && String(r.expiry_date).slice(0, 10) < today)
    }));
    res.json({ documents });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
app.get("/api/policies/:id", requireAuth, (req, res) => {
  const doc = db.prepare(`SELECT * FROM policy_documents WHERE id = ?`).get(String(req.params.id));
  if (!doc) {
    res.status(404).json({ error: "Policy document not found." });
    return;
  }
  const versions = db.prepare(
    `SELECT id, document_id, version_number, file_name, content_sha256, page_count, chunk_count,
            effective_date, expiry_date, is_active, processing_status, change_summary, raw_pages_json, created_at
     FROM policy_versions WHERE document_id = ? ORDER BY created_at DESC`
  ).all(String(req.params.id));
  res.json({
    document: doc,
    versions: versions.map((v) => ({
      ...v,
      rawPages: JSON.parse(String(v.raw_pages_json || "[]")),
      raw_pages_json: void 0
    }))
  });
});
app.get("/api/policies/:id/diff", requireAuth, (req, res) => {
  const fromId = String(req.query.fromVersionId || "");
  const toId = String(req.query.toVersionId || "");
  const docId = String(req.params.id);
  const fromVer = db.prepare(`SELECT version_number, raw_pages_json FROM policy_versions WHERE id = ? AND document_id = ?`).get(fromId, docId);
  const toVer = db.prepare(`SELECT version_number, raw_pages_json FROM policy_versions WHERE id = ? AND document_id = ?`).get(toId, docId);
  if (!fromVer || !toVer) {
    res.status(404).json({ error: "One or both policy versions were not found." });
    return;
  }
  const joinPages = (json) => {
    const pages = JSON.parse(json || "[]");
    return pages.map((p) => `[Page ${p.pageNumber}]
${p.text}`).join("\n");
  };
  const diff = computeSimpleLineDiff(joinPages(fromVer.raw_pages_json), joinPages(toVer.raw_pages_json));
  res.json({
    fromVersion: fromVer.version_number,
    toVersion: toVer.version_number,
    diff
  });
});
app.post("/api/policies/upload", requireAuth, requireAdmin, upload.single("file"), async (req, res) => {
  try {
    const file = req.file;
    if (!file) {
      res.status(400).json({ error: "Please select a PDF file to upload." });
      return;
    }
    if (!isValidPdfBuffer(file.buffer)) {
      res.status(400).json({ error: "Uploaded file is not a valid PDF document." });
      return;
    }
    const meta = z2.object({
      title: z2.string().trim().min(3).max(160),
      category: z2.string().trim().min(2).max(80),
      description: z2.string().trim().max(500).default(""),
      versionNumber: z2.string().trim().min(1).max(32).default("1.0"),
      effectiveDate: z2.string().regex(/^\d{4}-\d{2}-\d{2}$/, "Use YYYY-MM-DD format"),
      expiryDate: z2.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional().or(z2.literal("")),
      changeSummary: z2.string().trim().max(400).default("Initial upload"),
      documentId: z2.string().uuid().optional().or(z2.literal(""))
    }).parse(req.body);
    const processed = await extractPdfPages(file.buffer);
    const dup = db.prepare(
      `SELECT d.title, v.version_number FROM policy_versions v
       INNER JOIN policy_documents d ON d.id = v.document_id
       WHERE v.content_sha256 = ? AND d.status = 'active'`
    ).get(processed.sha256);
    if (dup) {
      res.status(409).json({
        error: `Duplicate PDF detected: identical content already exists in "${dup.title}" (v${dup.version_number}).`
      });
      return;
    }
    const safeFileName = `${crypto7.randomUUID()}.pdf`;
    const targetPath = path2.resolve(POLICIES_DIR, safeFileName);
    if (!isPathInsideDir(targetPath, POLICIES_DIR)) {
      res.status(400).json({ error: "Invalid destination path." });
      return;
    }
    fs2.writeFileSync(targetPath, file.buffer);
    const chunks = chunkPages(processed.pages);
    const embeddings = await embedBatch(chunks.map((c) => `${meta.title} | ${c.sectionTitle}
${c.content}`));
    const now = nowIso();
    const versionId = crypto7.randomUUID();
    let docId = meta.documentId || "";
    if (docId) {
      const existingDoc = db.prepare(`SELECT id FROM policy_documents WHERE id = ?`).get(docId);
      if (!existingDoc) {
        fs2.unlinkSync(targetPath);
        res.status(404).json({ error: "Target policy document for update not found." });
        return;
      }
      db.prepare(`UPDATE policy_versions SET is_active = 0 WHERE document_id = ?`).run(docId);
      db.prepare(`UPDATE policy_documents SET title = ?, category = ?, description = ?, current_version_id = ?, updated_at = ? WHERE id = ?`).run(
        meta.title,
        meta.category,
        meta.description,
        versionId,
        now,
        docId
      );
    } else {
      docId = crypto7.randomUUID();
      db.prepare(
        `INSERT INTO policy_documents (id, title, category, description, current_version_id, status, created_by, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?)`
      ).run(docId, meta.title, meta.category, meta.description, versionId, req.user.id, now, now);
    }
    db.prepare(
      `INSERT INTO policy_versions (
        id, document_id, version_number, file_name, stored_path, content_sha256,
        page_count, chunk_count, effective_date, expiry_date, is_active, processing_status,
        raw_pages_json, uploaded_by, change_summary, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'ready', ?, ?, ?, ?)`
    ).run(
      versionId,
      docId,
      meta.versionNumber,
      path2.basename(file.originalname),
      safeFileName,
      processed.sha256,
      processed.pageCount,
      chunks.length,
      meta.effectiveDate,
      meta.expiryDate || null,
      JSON.stringify(processed.pages),
      req.user.id,
      meta.changeSummary,
      now
    );
    const insertChunk = db.prepare(
      `INSERT INTO policy_chunks (
        id, document_id, version_id, chunk_index, page_number, section_title,
        content, token_estimate, embedding_json, embedding_model, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    chunks.forEach((ch, idx) => {
      const vec = embeddings[idx];
      insertChunk.run(
        crypto7.randomUUID(),
        docId,
        versionId,
        ch.chunkIndex,
        ch.pageNumber,
        ch.sectionTitle,
        ch.content,
        ch.tokenEstimate,
        vec ? JSON.stringify(vec) : null,
        vec ? GEMINI_EMBEDDING_MODEL : "bm25-ready",
        now
      );
    });
    const embeddedCount = embeddings.filter(Boolean).length;
    logAudit({
      userId: req.user.id,
      userEmail: req.user.email,
      action: meta.documentId ? "POLICY_UPDATE" : "POLICY_UPLOAD",
      entityType: "policy",
      entityId: docId,
      details: `${meta.title} v${meta.versionNumber}: ${processed.pageCount} pages, ${chunks.length} chunks (${embeddedCount} embedded).`
    });
    notifyAllActiveUsers(
      meta.documentId ? "Policy Updated" : "New Policy Published",
      `${meta.title} (v${meta.versionNumber}) is now available in the Policy Library.`,
      "info",
      "policy",
      docId
    );
    res.status(201).json({
      documentId: docId,
      versionId,
      pageCount: processed.pageCount,
      chunkCount: chunks.length,
      embeddedCount
    });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
app.delete("/api/policies/:id", requireAuth, requireAdmin, (req, res) => {
  try {
    const docId = String(req.params.id);
    const doc = db.prepare(`SELECT id, title FROM policy_documents WHERE id = ?`).get(docId);
    if (!doc) {
      res.status(404).json({ error: "Policy document not found." });
      return;
    }
    const versions = db.prepare(`SELECT stored_path FROM policy_versions WHERE document_id = ?`).all(docId);
    for (const v of versions) {
      if (v.stored_path) {
        const p = path2.resolve(POLICIES_DIR, path2.basename(v.stored_path));
        if (isPathInsideDir(p, POLICIES_DIR) && fs2.existsSync(p)) {
          fs2.unlinkSync(p);
        }
      }
    }
    db.prepare(`DELETE FROM policy_documents WHERE id = ?`).run(docId);
    logAudit({
      userId: req.user.id,
      userEmail: req.user.email,
      action: "POLICY_DELETE",
      entityType: "policy",
      entityId: docId,
      details: `Deleted policy "${doc.title}" and all associated vector chunks.`
    });
    res.json({ success: true });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
app.get("/api/chat/conversations", requireAuth, (req, res) => {
  const convs = db.prepare(
    `SELECT id, title, created_at, updated_at FROM chat_conversations WHERE user_id = ? ORDER BY updated_at DESC LIMIT 50`
  ).all(req.user.id);
  res.json({ conversations: convs });
});
app.get("/api/chat/conversations/:id/messages", requireAuth, (req, res) => {
  const conv = db.prepare(`SELECT id, user_id, title FROM chat_conversations WHERE id = ?`).get(String(req.params.id));
  if (!conv || conv.user_id !== req.user.id) {
    res.status(404).json({ error: "Conversation not found." });
    return;
  }
  const msgs = db.prepare(
    `SELECT id, role, content, citations_json, insufficient_evidence, created_at FROM chat_messages WHERE conversation_id = ? ORDER BY created_at ASC`
  ).all(conv.id);
  res.json({
    conversation: conv,
    messages: msgs.map((m) => ({
      id: String(m.id),
      role: String(m.role),
      content: String(m.content),
      citations: JSON.parse(String(m.citations_json || "[]")),
      insufficientEvidence: Boolean(m.insufficient_evidence),
      createdAt: String(m.created_at)
    }))
  });
});
app.delete("/api/chat/conversations/:id", requireAuth, (req, res) => {
  const conv = db.prepare(`SELECT id, user_id FROM chat_conversations WHERE id = ?`).get(String(req.params.id));
  if (!conv || conv.user_id !== req.user.id) {
    res.status(404).json({ error: "Conversation not found." });
    return;
  }
  db.prepare(`DELETE FROM chat_conversations WHERE id = ?`).run(conv.id);
  res.json({ success: true });
});
app.post("/api/chat/ask", requireAuth, async (req, res) => {
  try {
    const body = z2.object({
      conversationId: z2.string().uuid().optional().nullable(),
      question: z2.string().trim().min(3, "Enter a policy question").max(2e3)
    }).parse(req.body);
    const now = nowIso();
    let convId = body.conversationId || "";
    if (convId) {
      const existing = db.prepare(`SELECT id, user_id FROM chat_conversations WHERE id = ?`).get(convId);
      if (!existing || existing.user_id !== req.user.id) {
        res.status(404).json({ error: "Conversation not found." });
        return;
      }
    } else {
      convId = crypto7.randomUUID();
      const title = body.question.slice(0, 64) + (body.question.length > 64 ? "\u2026" : "");
      db.prepare(`INSERT INTO chat_conversations (id, user_id, title, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`).run(
        convId,
        req.user.id,
        title,
        now,
        now
      );
    }
    const priorMsgs = db.prepare(
      `SELECT role, content FROM chat_messages WHERE conversation_id = ? ORDER BY created_at DESC LIMIT 6`
    ).all(convId);
    priorMsgs.reverse();
    const userMsgId = crypto7.randomUUID();
    db.prepare(
      `INSERT INTO chat_messages (id, conversation_id, role, content, citations_json, insufficient_evidence, created_at)
       VALUES (?, ?, 'user', ?, '[]', 0, ?)`
    ).run(userMsgId, convId, body.question, now);
    const reply = await answerPolicyQuestion(body.question, priorMsgs);
    const assistantMsgId = crypto7.randomUUID();
    const replyTime = nowIso();
    db.prepare(
      `INSERT INTO chat_messages (id, conversation_id, role, content, citations_json, insufficient_evidence, created_at)
       VALUES (?, ?, 'assistant', ?, ?, ?, ?)`
    ).run(
      assistantMsgId,
      convId,
      reply.answer,
      JSON.stringify(reply.citations),
      reply.insufficientEvidence ? 1 : 0,
      replyTime
    );
    db.prepare(`UPDATE chat_conversations SET updated_at = ? WHERE id = ?`).run(replyTime, convId);
    res.json({
      conversationId: convId,
      userMessage: { id: userMsgId, role: "user", content: body.question, citations: [], insufficientEvidence: false, createdAt: now },
      assistantMessage: {
        id: assistantMsgId,
        role: "assistant",
        content: reply.answer,
        citations: reply.citations,
        insufficientEvidence: reply.insufficientEvidence,
        createdAt: replyTime
      }
    });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
app.get("/api/approvals", requireAuth, requireAdmin, (req, res) => {
  const status = typeof req.query.status === "string" && req.query.status !== "ALL" ? req.query.status : null;
  const rows = db.prepare(
    `SELECT ar.id, ar.assessment_id, ar.status, ar.reviewer_comments, ar.decided_at, ar.created_at,
            a.title, a.category, a.proposed_action, a.description, a.explanation, a.verdict, a.evidence_strength,
            req_u.full_name as requester_name, req_u.email as requester_email, req_u.department as requester_department,
            rev_u.full_name as reviewer_name
     FROM approval_requests ar
     INNER JOIN assessments a ON a.id = ar.assessment_id
     INNER JOIN users req_u ON req_u.id = ar.requested_by
     LEFT JOIN users rev_u ON rev_u.id = ar.reviewer_id
     ${status ? "WHERE ar.status = ?" : ""}
     ORDER BY CASE WHEN ar.status = 'PENDING' THEN 0 ELSE 1 END, ar.created_at DESC`
  ).all(...status ? [status] : []);
  const enriched = rows.map((r) => ({
    ...r,
    evidence: db.prepare(
      `SELECT document_title, version_number, page_number, clause_reference, quoted_text, rationale
       FROM assessment_evidence WHERE assessment_id = ?`
    ).all(String(r.assessment_id))
  }));
  res.json({ approvals: enriched });
});
app.post("/api/approvals/:id/decide", requireAuth, requireAdmin, (req, res) => {
  try {
    const body = z2.object({
      decision: z2.enum(["APPROVED", "REJECTED", "INFO_REQUESTED"]),
      comments: z2.string().trim().min(3, "Please provide a reviewer comment explaining the decision").max(1500)
    }).parse(req.body);
    const approvalId = String(req.params.id);
    const reqRow = db.prepare(
      `SELECT ar.id, ar.assessment_id, ar.requested_by, a.title
       FROM approval_requests ar
       INNER JOIN assessments a ON a.id = ar.assessment_id
       WHERE ar.id = ?`
    ).get(approvalId);
    if (!reqRow) {
      res.status(404).json({ error: "Approval request not found." });
      return;
    }
    const now = nowIso();
    db.prepare(
      `UPDATE approval_requests SET status = ?, reviewer_id = ?, reviewer_comments = ?, decided_at = ?, updated_at = ? WHERE id = ?`
    ).run(body.decision, req.user.id, body.comments, now, now, approvalId);
    db.prepare(`UPDATE assessments SET approval_status = ?, updated_at = ? WHERE id = ?`).run(
      body.decision,
      now,
      reqRow.assessment_id
    );
    const label = body.decision === "APPROVED" ? "Approved" : body.decision === "REJECTED" ? "Rejected" : "Additional Information Requested";
    createNotification({
      userId: reqRow.requested_by,
      title: `Proposal ${label}`,
      message: `${req.user.full_name} reviewed "${reqRow.title}": ${body.comments}`,
      type: body.decision === "APPROVED" ? "success" : body.decision === "REJECTED" ? "error" : "warning",
      relatedType: "assessment",
      relatedId: reqRow.assessment_id
    });
    logAudit({
      userId: req.user.id,
      userEmail: req.user.email,
      action: `APPROVAL_${body.decision}`,
      entityType: "approval",
      entityId: approvalId,
      details: `Decision on "${reqRow.title}": ${body.comments}`
    });
    res.json({ success: true, status: body.decision, decidedAt: now });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
app.get("/api/admin/users", requireAuth, requireAdmin, (req, res) => {
  const search = typeof req.query.search === "string" ? req.query.search.trim().toLowerCase() : "";
  const rows = db.prepare(
    `SELECT u.id, u.email, u.full_name, u.department, u.job_title, u.role, u.is_active, u.created_at, u.last_login_at,
            (SELECT COUNT(*) FROM assessments a WHERE a.user_id = u.id) as assessment_count
     FROM users u
     ${search ? "WHERE LOWER(u.full_name) LIKE ? OR LOWER(u.email) LIKE ? OR LOWER(u.department) LIKE ?" : ""}
     ORDER BY u.created_at DESC`
  ).all(...search ? [`%${search}%`, `%${search}%`, `%${search}%`] : []);
  res.json({ users: rows });
});
app.patch("/api/admin/users/:id", requireAuth, requireAdmin, (req, res) => {
  try {
    const body = z2.object({
      role: z2.enum(["admin", "employee"]).optional(),
      isActive: z2.boolean().optional()
    }).parse(req.body);
    const targetId = String(req.params.id);
    const target = db.prepare(`SELECT id, email, role, is_active FROM users WHERE id = ?`).get(targetId);
    if (!target) {
      res.status(404).json({ error: "User not found." });
      return;
    }
    if (targetId === req.user.id && body.isActive === false) {
      res.status(400).json({ error: "You cannot deactivate your own active administrator account." });
      return;
    }
    const nextRole = body.role ?? target.role;
    const nextActive = body.isActive !== void 0 ? body.isActive ? 1 : 0 : target.is_active;
    if (target.role === "admin" && (nextRole !== "admin" || nextActive === 0)) {
      const adminCnt = db.prepare(`SELECT COUNT(*) as cnt FROM users WHERE role = 'admin' AND is_active = 1`).get().cnt;
      if (adminCnt <= 1) {
        res.status(400).json({ error: "Cannot remove or deactivate the last active administrator." });
        return;
      }
    }
    db.prepare(`UPDATE users SET role = ?, is_active = ? WHERE id = ?`).run(nextRole, nextActive, targetId);
    if (nextActive === 0) revokeAllUserSessions(targetId);
    logAudit({
      userId: req.user.id,
      userEmail: req.user.email,
      action: "USER_UPDATE",
      entityType: "user",
      entityId: targetId,
      details: `Updated ${target.email}: role=${nextRole}, active=${Boolean(nextActive)}.`
    });
    res.json({ success: true });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
app.get("/api/admin/audit-logs", requireAuth, requireAdmin, (req, res) => {
  const action = typeof req.query.action === "string" && req.query.action !== "ALL" ? req.query.action : null;
  const search = typeof req.query.search === "string" ? req.query.search.trim().toLowerCase() : "";
  const clauses = [];
  const params = [];
  if (action) {
    clauses.push("action = ?");
    params.push(action);
  }
  if (search) {
    clauses.push('(LOWER(details) LIKE ? OR LOWER(COALESCE(user_email, "")) LIKE ?)');
    params.push(`%${search}%`, `%${search}%`);
  }
  const logs = db.prepare(
    `SELECT * FROM audit_logs ${clauses.length ? `WHERE ${clauses.join(" AND ")}` : ""} ORDER BY created_at DESC LIMIT 300`
  ).all(...params);
  res.json({ logs });
});
app.get("/api/admin/feedback", requireAuth, requireAdmin, (_req, res) => {
  const rows = db.prepare(
    `SELECT f.*, a.title as assessment_title, a.verdict as assessment_verdict, u.full_name as user_name, u.email as user_email
     FROM feedback f
     INNER JOIN assessments a ON a.id = f.assessment_id
     INNER JOIN users u ON u.id = f.user_id
     ORDER BY f.created_at DESC`
  ).all();
  res.json({ feedback: rows });
});
app.patch("/api/admin/feedback/:id", requireAuth, requireAdmin, (req, res) => {
  try {
    const { status } = z2.object({ status: z2.enum(["OPEN", "REVIEWED", "RESOLVED"]) }).parse(req.body);
    db.prepare(`UPDATE feedback SET review_status = ?, reviewed_by = ? WHERE id = ?`).run(
      status,
      req.user.id,
      String(req.params.id)
    );
    res.json({ success: true });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
app.get("/api/notifications", requireAuth, (req, res) => {
  const items = db.prepare(
    `SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 50`
  ).all(req.user.id);
  const unread = db.prepare(`SELECT COUNT(*) as cnt FROM notifications WHERE user_id = ? AND is_read = 0`).get(req.user.id).cnt;
  res.json({ notifications: items, unreadCount: unread });
});
app.post("/api/notifications/:id/read", requireAuth, (req, res) => {
  db.prepare(`UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?`).run(String(req.params.id), req.user.id);
  res.json({ success: true });
});
app.post("/api/notifications/read-all", requireAuth, (req, res) => {
  db.prepare(`UPDATE notifications SET is_read = 1 WHERE user_id = ?`).run(req.user.id);
  res.json({ success: true });
});
app.get("/api/architecture/status", requireAuth, (_req, res) => {
  const lastRun = db.prepare(
    `SELECT id, assessment_id, query_text, stages_json, retrieved_chunks_json, duration_ms, created_at
     FROM pipeline_runs ORDER BY created_at DESC LIMIT 1`
  ).get();
  const stats = db.prepare(
    `SELECT
      (SELECT COUNT(*) FROM policy_documents WHERE status = 'active') as activeDocs,
      (SELECT COUNT(*) FROM policy_versions WHERE is_active = 1) as activeVersions,
      (SELECT COUNT(*) FROM policy_chunks c INNER JOIN policy_versions v ON v.id = c.version_id WHERE v.is_active = 1) as activeChunks,
      (SELECT COUNT(*) FROM policy_chunks c INNER JOIN policy_versions v ON v.id = c.version_id WHERE v.is_active = 1 AND c.embedding_json IS NOT NULL) as embeddedChunks`
  ).get();
  res.json({
    models: {
      reasoningModel: GEMINI_MODEL,
      embeddingModel: GEMINI_EMBEDDING_MODEL,
      geminiConfigured: isGeminiConfigured()
    },
    indexStats: stats,
    lastRun: lastRun ? {
      id: String(lastRun.id),
      assessmentId: lastRun.assessment_id ? String(lastRun.assessment_id) : null,
      queryText: String(lastRun.query_text),
      stages: JSON.parse(String(lastRun.stages_json || "[]")),
      retrievedChunks: JSON.parse(String(lastRun.retrieved_chunks_json || "[]")),
      durationMs: Number(lastRun.duration_ms),
      createdAt: String(lastRun.created_at)
    } : null
  });
});
app.get("/api/exports/:dataset/:format", requireAuth, requireAdmin, async (req, res) => {
  try {
    const dataset = String(req.params.dataset);
    const format = String(req.params.format);
    let title = "";
    let headers = [];
    let rows = [];
    if (dataset === "assessments") {
      title = "Assessments Export";
      headers = ["ID", "Title", "Category", "Employee", "Verdict", "Evidence", "Approval Status", "Date"];
      const data = db.prepare(
        `SELECT a.id, a.title, a.category, u.full_name, a.verdict, a.evidence_strength, a.approval_status, a.created_at
         FROM assessments a INNER JOIN users u ON u.id = a.user_id ORDER BY a.created_at DESC`
      ).all();
      rows = data.map((r) => [
        String(r.id).slice(0, 8),
        String(r.title),
        String(r.category),
        String(r.full_name),
        String(r.verdict),
        String(r.evidence_strength),
        String(r.approval_status),
        String(r.created_at).slice(0, 10)
      ]);
    } else if (dataset === "policies") {
      title = "Policy Documents Inventory";
      headers = ["Title", "Category", "Version", "Pages", "Chunks", "Effective", "Expiry", "Status"];
      const data = db.prepare(
        `SELECT d.title, d.category, v.version_number, v.page_count, v.chunk_count, v.effective_date, v.expiry_date, d.status
         FROM policy_documents d LEFT JOIN policy_versions v ON v.id = d.current_version_id ORDER BY d.updated_at DESC`
      ).all();
      rows = data.map((r) => [
        String(r.title),
        String(r.category),
        String(r.version_number ?? ""),
        String(r.page_count ?? 0),
        String(r.chunk_count ?? 0),
        String(r.effective_date ?? ""),
        String(r.expiry_date ?? "None"),
        String(r.status)
      ]);
    } else if (dataset === "approvals") {
      title = "Approval Records Export";
      headers = ["Title", "Requester", "Status", "Reviewer", "Comments", "Decided At"];
      const data = db.prepare(
        `SELECT a.title, u1.full_name as req_name, ar.status, u2.full_name as rev_name, ar.reviewer_comments, ar.decided_at
         FROM approval_requests ar
         INNER JOIN assessments a ON a.id = ar.assessment_id
         INNER JOIN users u1 ON u1.id = ar.requested_by
         LEFT JOIN users u2 ON u2.id = ar.reviewer_id
         ORDER BY ar.created_at DESC`
      ).all();
      rows = data.map((r) => [
        String(r.title),
        String(r.req_name),
        String(r.status),
        String(r.rev_name ?? "Pending"),
        String(r.reviewer_comments ?? ""),
        String(r.decided_at ?? "").slice(0, 10)
      ]);
    } else if (dataset === "audit-logs") {
      title = "Audit Trail Export";
      headers = ["Timestamp", "User", "Action", "Entity", "Details"];
      const data = db.prepare(`SELECT created_at, user_email, action, entity_type, details FROM audit_logs ORDER BY created_at DESC LIMIT 500`).all();
      rows = data.map((r) => [
        String(r.created_at).slice(0, 19).replace("T", " "),
        String(r.user_email ?? "system"),
        String(r.action),
        String(r.entity_type),
        String(r.details)
      ]);
    } else if (dataset === "users") {
      title = "User Activity Export";
      headers = ["Name", "Email", "Department", "Role", "Status", "Assessments", "Last Login"];
      const data = db.prepare(
        `SELECT u.full_name, u.email, u.department, u.role, u.is_active,
                (SELECT COUNT(*) FROM assessments a WHERE a.user_id = u.id) as cnt, u.last_login_at
         FROM users u ORDER BY u.created_at DESC`
      ).all();
      rows = data.map((r) => [
        String(r.full_name),
        String(r.email),
        String(r.department),
        String(r.role),
        r.is_active ? "Active" : "Inactive",
        String(r.cnt),
        String(r.last_login_at ?? "Never").slice(0, 10)
      ]);
    } else {
      res.status(400).json({ error: "Unknown export dataset." });
      return;
    }
    if (format === "csv") {
      const csv = buildCsv(headers, rows);
      res.setHeader("Content-Type", "text/csv; charset=utf-8");
      res.setHeader("Content-Disposition", `attachment; filename="POLICYAI-${dataset}.csv"`);
      res.send(csv);
    } else if (format === "pdf") {
      const pdfBuf = await generateSummaryTablePdfBuffer(title, `Generated ${(/* @__PURE__ */ new Date()).toISOString().slice(0, 10)}`, headers, rows);
      res.setHeader("Content-Type", "application/pdf");
      res.setHeader("Content-Disposition", `attachment; filename="POLICYAI-${dataset}.pdf"`);
      res.send(pdfBuf);
    } else {
      res.status(400).json({ error: "Unsupported format. Use csv or pdf." });
    }
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});
app.use((err, _req, res, next) => {
  if (err && (err instanceof multer.MulterError || /PDF/.test(err.message))) {
    res.status(400).json({ error: err.message });
    return;
  }
  next(err);
});
async function startServer() {
  const isProd = process.env.NODE_ENV === "production";
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa"
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path2.resolve(process.cwd(), "dist");
    app.use(express.static(distDir));
    app.use("/src/assets", express.static(path2.resolve(distDir, "src/assets")));
    app.get(/.*/, (_req, res) => {
      res.sendFile(path2.resolve(distDir, "index.html"));
    });
  }
  app.listen(PORT, "0.0.0.0", () => {
    console.log(`POLICYAI server listening on http://localhost:${PORT}`);
    seedSamplePoliciesIfEmpty().then((res) => {
      if (res.seeded) {
        console.log(`Seeded ${res.count} enterprise sample policy documents.`);
      }
    }).catch((err) => console.error("Sample policy seed error:", err));
  });
}
startServer().catch((err) => {
  console.error("Failed to start POLICYAI server:", err);
  process.exit(1);
});
