import 'dotenv/config';
import express, { type Request, type Response, type NextFunction } from 'express';
import path from 'node:path';
import fs from 'node:fs';
import crypto from 'node:crypto';
import multer from 'multer';
import { z } from 'zod';
import { createServer as createViteServer } from 'vite';

import { db, initializeDatabase, POLICIES_DIR, isPathInsideDir, nowIso } from './server/db';
import {
  hashPassword,
  verifyPassword,
  hashToken,
  createSession,
  revokeSession,
  revokeAllUserSessions,
  hasAdminAccount,
  requireAuth,
  requireAdmin,
  sanitizeUser,
  type AuthedRequest,
  type AuthUser,
} from './server/auth';
import { seedSamplePoliciesIfEmpty } from './server/seed';
import { extractPdfPages, isValidPdfBuffer } from './server/rag/pdfProcessor';
import { chunkPages } from './server/rag/textChunker';
import { embedBatch } from './server/rag/embeddings';
import { computeSimpleLineDiff, isPolicyVersionEffective } from './server/rag/vectorMath';
import { runComplianceRagPipeline, type PipelineStageEvent } from './server/rag/ragPipeline';
import { answerPolicyQuestion } from './server/ai/policyAssistant';
import { isGeminiConfigured, GEMINI_MODEL, GEMINI_EMBEDDING_MODEL } from './server/ai/geminiClient';
import { logAudit } from './server/services/auditService';
import { createNotification, notifyAllAdmins, notifyAllActiveUsers } from './server/services/notificationService';
import {
  buildCsv,
  generateAssessmentPdfBuffer,
  generateSummaryTablePdfBuffer,
} from './server/services/reportGenerator';

// Boot SQLite schema immediately
initializeDatabase();

const app = express();
const PORT = Number(process.env.PORT || 3000);

app.use(express.json({ limit: '2mb' }));

// File upload handler (in-memory buffer validated for %PDF- magic bytes before disk write)
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 15 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const extOk = file.originalname.toLowerCase().endsWith('.pdf');
    const mimeOk = file.mimetype === 'application/pdf' || file.mimetype === 'application/octet-stream';
    if (!extOk || !mimeOk) {
      cb(new Error('Only valid PDF documents (.pdf) are allowed.'));
      return;
    }
    cb(null, true);
  },
});

function formatZodError(err: z.ZodError): string {
  return err.issues.map((i) => `${i.path.join('.') || 'input'}: ${i.message}`).join('; ');
}

function getClientError(err: unknown): { status: number; message: string } {
  if (err instanceof z.ZodError) {
    return { status: 400, message: formatZodError(err) };
  }
  const msg = err instanceof Error ? err.message : 'An unexpected server error occurred.';
  if (/GEMINI_API_KEY/i.test(msg)) return { status: 503, message: msg };
  if (/API_KEY_INVALID|PERMISSION_DENIED/i.test(msg)) {
    return { status: 502, message: 'Gemini API authentication failed. Please verify the API key in Settings > Secrets.' };
  }
  if (/RESOURCE_EXHAUSTED|429/i.test(msg)) {
    return { status: 429, message: 'AI service rate limit reached. Please wait a moment and try again.' };
  }
  return { status: 500, message: msg };
}

// ---------- Health & Bootstrap ----------

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', hasAdmin: hasAdminAccount(), aiConfigured: isGeminiConfigured() });
});

app.get('/api/auth/status', (_req, res) => {
  res.json({
    hasAdmin: hasAdminAccount(),
    adminSetupCodeRequired: Boolean(process.env.ADMIN_SETUP_CODE?.trim()),
    aiConfigured: isGeminiConfigured(),
  });
});

// ---------- Authentication Routes ----------

const RegisterSchema = z.object({
  email: z.string().trim().email('Enter a valid work email address').max(180),
  fullName: z.string().trim().min(2, 'Full name is required').max(120),
  department: z.string().trim().min(2).max(80).default('General'),
  jobTitle: z.string().trim().min(2).max(80).default('Employee'),
  password: z.string().min(8, 'Password must be at least 8 characters').max(128),
});

const SetupAdminSchema = RegisterSchema.extend({
  setupCode: z.string().optional(),
});

app.post('/api/auth/setup-admin', (req, res) => {
  try {
    if (hasAdminAccount()) {
      res.status(409).json({ error: 'An administrator account has already been configured.' });
      return;
    }

    const body = SetupAdminSchema.parse(req.body);
    const requiredCode = process.env.ADMIN_SETUP_CODE?.trim();
    if (requiredCode && body.setupCode?.trim() !== requiredCode) {
      res.status(403).json({ error: 'Invalid administrator setup code.' });
      return;
    }

    const email = body.email.toLowerCase();
    const existing = db.prepare(`SELECT id FROM users WHERE email = ?`).get(email);
    if (existing) {
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }

    const userId = crypto.randomUUID();
    const now = nowIso();
    const passwordHash = hashPassword(body.password);

    db.prepare(
      `INSERT INTO users (id, email, full_name, department, job_title, role, password_hash, is_active, created_at, last_login_at)
       VALUES (?, ?, ?, ?, ?, 'admin', ?, 1, ?, ?)`
    ).run(userId, email, body.fullName, body.department || 'Compliance', body.jobTitle || 'Compliance Administrator', passwordHash, now, now);

    const session = createSession(userId);
    const user = db.prepare(`SELECT id, email, full_name, department, job_title, role, is_active, created_at, last_login_at FROM users WHERE id = ?`).get(userId) as unknown as AuthUser;

    logAudit({
      userId,
      userEmail: email,
      action: 'ADMIN_BOOTSTRAP',
      entityType: 'user',
      entityId: userId,
      details: 'Initial administrator account claimed and created.',
    });

    res.status(201).json({ token: session.token, expiresAt: session.expiresAt, user: sanitizeUser(user) });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

app.post('/api/auth/register', (req, res) => {
  try {
    const body = RegisterSchema.parse(req.body);
    const email = body.email.toLowerCase();
    const existing = db.prepare(`SELECT id FROM users WHERE email = ?`).get(email);
    if (existing) {
      res.status(409).json({ error: 'An account with this email address already exists.' });
      return;
    }

    const userId = crypto.randomUUID();
    const now = nowIso();
    const passwordHash = hashPassword(body.password);

    // Self-registration always receives the employee role
    db.prepare(
      `INSERT INTO users (id, email, full_name, department, job_title, role, password_hash, is_active, created_at, last_login_at)
       VALUES (?, ?, ?, ?, ?, 'employee', ?, 1, ?, ?)`
    ).run(userId, email, body.fullName, body.department, body.jobTitle, passwordHash, now, now);

    const session = createSession(userId);
    const user = db.prepare(`SELECT id, email, full_name, department, job_title, role, is_active, created_at, last_login_at FROM users WHERE id = ?`).get(userId) as unknown as AuthUser;

    logAudit({
      userId,
      userEmail: email,
      action: 'USER_REGISTER',
      entityType: 'user',
      entityId: userId,
      details: `New employee account registered (${body.department}).`,
    });

    notifyAllAdmins(
      'New Employee Registration',
      `${body.fullName} (${email}) joined from ${body.department}.`,
      'info',
      'user',
      userId
    );

    res.status(201).json({ token: session.token, expiresAt: session.expiresAt, user: sanitizeUser(user) });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

const LoginSchema = z.object({
  email: z.string().trim().email('Enter a valid email address'),
  password: z.string().min(1, 'Password is required'),
});

app.post('/api/auth/login', (req, res) => {
  try {
    const body = LoginSchema.parse(req.body);
    const email = body.email.toLowerCase();
    const row = db.prepare(
      `SELECT id, email, full_name, department, job_title, role, password_hash, is_active, created_at, last_login_at
       FROM users WHERE email = ?`
    ).get(email) as (AuthUser & { password_hash: string }) | undefined;

    if (!row || !verifyPassword(body.password, row.password_hash)) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    if (!row.is_active) {
      res.status(403).json({ error: 'This account has been deactivated. Contact your administrator.' });
      return;
    }

    const now = nowIso();
    db.prepare(`UPDATE users SET last_login_at = ? WHERE id = ?`).run(now, row.id);
    const session = createSession(row.id);

    logAudit({
      userId: row.id,
      userEmail: row.email,
      action: 'USER_LOGIN',
      entityType: 'user',
      entityId: row.id,
      details: 'Successful sign-in.',
    });

    res.json({
      token: session.token,
      expiresAt: session.expiresAt,
      user: sanitizeUser({ ...row, last_login_at: now }),
    });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

app.post('/api/auth/logout', requireAuth, (req: AuthedRequest, res) => {
  if (req.sessionTokenHash) revokeSession(req.sessionTokenHash);
  if (req.user) {
    logAudit({
      userId: req.user.id,
      userEmail: req.user.email,
      action: 'USER_LOGOUT',
      entityType: 'user',
      entityId: req.user.id,
      details: 'User signed out.',
    });
  }
  res.json({ success: true });
});

app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
  res.json({ user: req.user });
});

// Password reset request (transparently issues a single-use token in-app since SMTP is not configured)
app.post('/api/auth/forgot-password', (req, res) => {
  try {
    const { email } = z.object({ email: z.string().trim().email() }).parse(req.body);
    const user = db.prepare(`SELECT id, email FROM users WHERE email = ? AND is_active = 1`).get(email.toLowerCase()) as
      | { id: string; email: string }
      | undefined;

    if (!user) {
      // Avoid enumerating whether an email exists while still giving honest guidance
      res.json({
        message: 'If an active account matches that email, a reset request has been recorded. Contact your administrator if you need immediate access.',
        emailConfigured: false,
      });
      return;
    }

    const rawToken = crypto.randomBytes(20).toString('hex');
    const tokenHash = hashToken(rawToken);
    const now = nowIso();
    const expiresAt = new Date(Date.now() + 30 * 60 * 1000).toISOString();

    db.prepare(
      `INSERT INTO password_resets (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`
    ).run(crypto.randomUUID(), user.id, tokenHash, expiresAt, now);

    notifyAllAdmins(
      'Password Reset Requested',
      `User ${user.email} requested a password reset token.`,
      'warning',
      'user',
      user.id
    );

    logAudit({
      userId: user.id,
      userEmail: user.email,
      action: 'PASSWORD_RESET_REQUEST',
      entityType: 'user',
      entityId: user.id,
      details: 'Single-use password reset token generated (30-minute expiry).',
    });

    res.json({
      message: 'Outbound email is not configured in this environment. Use the single-use verification code below within 30 minutes to reset your password.',
      emailConfigured: false,
      resetToken: rawToken,
      expiresAt,
    });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

app.post('/api/auth/reset-password', (req, res) => {
  try {
    const body = z.object({
      token: z.string().trim().min(10),
      newPassword: z.string().min(8).max(128),
    }).parse(req.body);

    const tokenHash = hashToken(body.token);
    const now = nowIso();
    const row = db.prepare(
      `SELECT pr.id, pr.user_id, pr.expires_at, pr.used_at, u.email
       FROM password_resets pr
       INNER JOIN users u ON u.id = pr.user_id
       WHERE pr.token_hash = ?`
    ).get(tokenHash) as { id: string; user_id: string; expires_at: string; used_at: string | null; email: string } | undefined;

    if (!row || row.used_at || row.expires_at < now) {
      res.status(400).json({ error: 'This reset code is invalid or expired.' });
      return;
    }

    const newHash = hashPassword(body.newPassword);
    db.prepare(`UPDATE users SET password_hash = ? WHERE id = ?`).run(newHash, row.user_id);
    db.prepare(`UPDATE password_resets SET used_at = ? WHERE id = ?`).run(now, row.id);
    revokeAllUserSessions(row.user_id);

    logAudit({
      userId: row.user_id,
      userEmail: row.email,
      action: 'PASSWORD_RESET_COMPLETE',
      entityType: 'user',
      entityId: row.user_id,
      details: 'Password reset completed; previous sessions revoked.',
    });

    res.json({ success: true, message: 'Password updated successfully. You may now sign in.' });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

// Profile & Password Change
app.patch('/api/profile', requireAuth, (req: AuthedRequest, res) => {
  try {
    const body = z.object({
      fullName: z.string().trim().min(2).max(120),
      department: z.string().trim().min(2).max(80),
      jobTitle: z.string().trim().min(2).max(80),
    }).parse(req.body);

    db.prepare(`UPDATE users SET full_name = ?, department = ?, job_title = ? WHERE id = ?`).run(
      body.fullName,
      body.department,
      body.jobTitle,
      req.user!.id
    );

    const updated = db.prepare(`SELECT id, email, full_name, department, job_title, role, is_active, created_at, last_login_at FROM users WHERE id = ?`).get(req.user!.id) as unknown as AuthUser;
    logAudit({
      userId: req.user!.id,
      userEmail: req.user!.email,
      action: 'PROFILE_UPDATE',
      entityType: 'user',
      entityId: req.user!.id,
      details: `Updated profile (${body.fullName}, ${body.department}).`,
    });

    res.json({ user: sanitizeUser(updated) });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

app.post('/api/profile/change-password', requireAuth, (req: AuthedRequest, res) => {
  try {
    const body = z.object({
      currentPassword: z.string().min(1),
      newPassword: z.string().min(8).max(128),
    }).parse(req.body);

    const row = db.prepare(`SELECT password_hash FROM users WHERE id = ?`).get(req.user!.id) as { password_hash: string };
    if (!verifyPassword(body.currentPassword, row.password_hash)) {
      res.status(400).json({ error: 'Current password is incorrect.' });
      return;
    }

    db.prepare(`UPDATE users SET password_hash = ? WHERE id = ?`).run(hashPassword(body.newPassword), req.user!.id);
    logAudit({
      userId: req.user!.id,
      userEmail: req.user!.email,
      action: 'PASSWORD_CHANGE',
      entityType: 'user',
      entityId: req.user!.id,
      details: 'Account password changed.',
    });

    res.json({ success: true });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

// ---------- Dashboard & Analytics ----------

app.get('/api/dashboard/stats', requireAuth, (req: AuthedRequest, res) => {
  try {
    const isAdmin = req.user!.role === 'admin';
    const userId = req.user!.id;

    const whereScope = isAdmin ? '1=1' : 'user_id = ?';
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
    ).get(...scopeParams) as Record<string, number | null>;

    const docCount = (db.prepare(`SELECT COUNT(*) as cnt FROM policy_documents WHERE status = 'active'`).get() as { cnt: number }).cnt;
    const employeeCount = (db.prepare(`SELECT COUNT(*) as cnt FROM users WHERE is_active = 1`).get() as { cnt: number }).cnt;
    const chunkCount = (
      db.prepare(
        `SELECT COUNT(*) as cnt FROM policy_chunks c
         INNER JOIN policy_versions v ON v.id = c.version_id
         INNER JOIN policy_documents d ON d.id = c.document_id
         WHERE d.status = 'active' AND v.is_active = 1`
      ).get() as { cnt: number }
    ).cnt;

    const recentAssessments = db.prepare(
      `SELECT a.id, a.title, a.category, a.verdict, a.approval_status, a.evidence_strength, a.created_at, u.full_name as user_name
       FROM assessments a
       INNER JOIN users u ON u.id = a.user_id
       WHERE ${isAdmin ? '1=1' : 'a.user_id = ?'}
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
        employees: employeeCount,
      },
      recentAssessments,
      byCategory,
      trend: trendRows,
    });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

app.get('/api/analytics', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
  try {
    const startDate = typeof req.query.startDate === 'string' && req.query.startDate ? req.query.startDate : '1970-01-01';
    const endDate = typeof req.query.endDate === 'string' && req.query.endDate ? `${req.query.endDate}T23:59:59.999Z` : '2999-12-31T23:59:59.999Z';
    const category = typeof req.query.category === 'string' && req.query.category !== 'ALL' ? req.query.category : null;

    const clauses = ['created_at >= ?', 'created_at <= ?'];
    const params: Array<string> = [startDate, endDate];
    if (category) {
      clauses.push('category = ?');
      params.push(category);
    }
    const whereSql = clauses.join(' AND ');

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
      approvalTrends,
    });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

// ---------- Compliance Assessment Engine (SSE + Persist) ----------

const AssessmentRequestSchema = z.object({
  title: z.string().trim().min(4, 'Assessment title must be at least 4 characters').max(160),
  category: z.string().trim().min(2).max(80),
  proposedAction: z.string().trim().min(8, 'Describe the proposed action clearly').max(500),
  description: z.string().trim().min(15, 'Provide a detailed description (at least 15 characters)').max(4000),
  additionalContext: z.string().trim().max(2000).optional().default(''),
});

app.post('/api/assessments/run', requireAuth, async (req: AuthedRequest, res: Response) => {
  const wantsStream = req.headers.accept?.includes('text/event-stream');

  let proposal;
  try {
    proposal = AssessmentRequestSchema.parse(req.body);
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
    return;
  }

  if (wantsStream) {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();
  }

  const sendEvent = (event: string, data: unknown) => {
    if (wantsStream && !res.writableEnded) {
      res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    }
  };

  try {
    logAudit({
      userId: req.user!.id,
      userEmail: req.user!.email,
      action: 'ASSESSMENT_SUBMIT',
      entityType: 'assessment',
      details: `Submitted proposal "${proposal.title}" (${proposal.category}).`,
    });

    const pipelineOut = await runComplianceRagPipeline(
      req.user!.id,
      proposal,
      (stageEvent: PipelineStageEvent) => {
        sendEvent('stage', stageEvent);
      }
    );

    const assessmentId = crypto.randomUUID();
    const now = nowIso();
    const approvalStatus = pipelineOut.result.verdict === 'REQUIRES APPROVAL' ? 'PENDING' : 'NOT_REQUIRED';

    db.prepare(
      `INSERT INTO assessments (
        id, user_id, title, category, proposed_action, description, additional_context,
        verdict, evidence_strength, explanation, risks_json, recommendations_json, missing_info_json,
        human_review_required, approval_status, model_used, pipeline_meta_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      assessmentId,
      req.user!.id,
      proposal.title,
      proposal.category,
      proposal.proposedAction,
      proposal.description,
      proposal.additionalContext || '',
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
        stages: pipelineOut.stages,
      }),
      now,
      now
    );

    // Link pipeline run to assessment
    db.prepare(`UPDATE pipeline_runs SET assessment_id = ? WHERE id = ?`).run(assessmentId, pipelineOut.runId);

    // Persist verified evidence citations
    const insertEv = db.prepare(
      `INSERT INTO assessment_evidence (
        id, assessment_id, chunk_id, document_id, document_title, version_number,
        page_number, clause_reference, quoted_text, relevance_score, rationale
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    for (const cite of pipelineOut.result.citations) {
      insertEv.run(
        crypto.randomUUID(),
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

    // Create Approval Request automatically when verdict requires approval
    if (approvalStatus === 'PENDING') {
      const approvalId = crypto.randomUUID();
      db.prepare(
        `INSERT INTO approval_requests (id, assessment_id, requested_by, status, created_at, updated_at)
         VALUES (?, ?, ?, 'PENDING', ?, ?)`
      ).run(approvalId, assessmentId, req.user!.id, now, now);

      notifyAllAdmins(
        'Approval Required',
        `${req.user!.full_name} submitted "${proposal.title}" — AI verdict: REQUIRES APPROVAL.`,
        'warning',
        'approval',
        approvalId
      );

      logAudit({
        userId: req.user!.id,
        userEmail: req.user!.email,
        action: 'APPROVAL_REQUESTED',
        entityType: 'approval',
        entityId: approvalId,
        details: `Created pending approval request for assessment "${proposal.title}".`,
      });
    }

    createNotification({
      userId: req.user!.id,
      title: 'Assessment Completed',
      message: `"${proposal.title}" evaluated as ${pipelineOut.result.verdict}.`,
      type:
        pipelineOut.result.verdict === 'COMPLIANT'
          ? 'success'
          : pipelineOut.result.verdict === 'NON-COMPLIANT'
          ? 'error'
          : 'warning',
      relatedType: 'assessment',
      relatedId: assessmentId,
    });

    logAudit({
      userId: req.user!.id,
      userEmail: req.user!.email,
      action: 'ASSESSMENT_RESULT',
      entityType: 'assessment',
      entityId: assessmentId,
      details: `Verdict: ${pipelineOut.result.verdict} (${pipelineOut.result.citations.length} verified citation(s)).`,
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
        stages: pipelineOut.stages,
      },
      createdAt: now,
    };

    if (wantsStream) {
      sendEvent('result', payload);
      res.end();
    } else {
      res.status(201).json(payload);
    }
  } catch (err) {
    const e = getClientError(err);
    if (wantsStream) {
      sendEvent('error', { error: e.message });
      res.end();
    } else {
      res.status(e.status).json({ error: e.message });
    }
  }
});

// Assessment History & Detail
app.get('/api/assessments', requireAuth, (req: AuthedRequest, res) => {
  try {
    const isAdmin = req.user!.role === 'admin';
    const search = typeof req.query.search === 'string' ? req.query.search.trim().toLowerCase() : '';
    const verdict = typeof req.query.verdict === 'string' && req.query.verdict !== 'ALL' ? req.query.verdict : null;
    const category = typeof req.query.category === 'string' && req.query.category !== 'ALL' ? req.query.category : null;
    const userFilter = isAdmin && typeof req.query.userId === 'string' && req.query.userId !== 'ALL' ? req.query.userId : null;
    const startDate = typeof req.query.startDate === 'string' && req.query.startDate ? req.query.startDate : null;
    const endDate = typeof req.query.endDate === 'string' && req.query.endDate ? `${req.query.endDate}T23:59:59.999Z` : null;

    const clauses: string[] = [];
    const params: Array<string> = [];

    if (!isAdmin) {
      clauses.push('a.user_id = ?');
      params.push(req.user!.id);
    } else if (userFilter) {
      clauses.push('a.user_id = ?');
      params.push(userFilter);
    }
    if (verdict) {
      clauses.push('a.verdict = ?');
      params.push(verdict);
    }
    if (category) {
      clauses.push('a.category = ?');
      params.push(category);
    }
    if (search) {
      clauses.push('(LOWER(a.title) LIKE ? OR LOWER(a.proposed_action) LIKE ?)');
      params.push(`%${search}%`, `%${search}%`);
    }
    if (startDate) {
      clauses.push('a.created_at >= ?');
      params.push(startDate);
    }
    if (endDate) {
      clauses.push('a.created_at <= ?');
      params.push(endDate);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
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

function loadFullAssessment(assessmentId: string) {
  const row = db.prepare(
    `SELECT a.*, u.full_name as submitter_name, u.email as submitter_email, u.department as submitter_department
     FROM assessments a
     INNER JOIN users u ON u.id = a.user_id
     WHERE a.id = ?`
  ).get(assessmentId) as Record<string, unknown> | undefined;

  if (!row) return null;

  const evidence = db.prepare(
    `SELECT id, chunk_id, document_id, document_title, version_number, page_number, clause_reference, quoted_text, relevance_score, rationale
     FROM assessment_evidence WHERE assessment_id = ? ORDER BY relevance_score DESC`
  ).all(assessmentId) as Array<Record<string, unknown>>;

  const approval = db.prepare(
    `SELECT ar.id, ar.status, ar.reviewer_comments, ar.decided_at, ar.created_at, u.full_name as reviewer_name
     FROM approval_requests ar
     LEFT JOIN users u ON u.id = ar.reviewer_id
     WHERE ar.assessment_id = ?`
  ).get(assessmentId) as Record<string, unknown> | undefined;

  return {
    id: String(row.id),
    userId: String(row.user_id),
    title: String(row.title),
    category: String(row.category),
    proposedAction: String(row.proposed_action),
    description: String(row.description),
    additionalContext: String(row.additional_context || ''),
    verdict: String(row.verdict),
    evidenceStrength: String(row.evidence_strength),
    explanation: String(row.explanation),
    risks: JSON.parse(String(row.risks_json || '[]')) as string[],
    recommendations: JSON.parse(String(row.recommendations_json || '[]')) as string[],
    missingInformation: JSON.parse(String(row.missing_info_json || '[]')) as string[],
    humanReviewRequired: Boolean(row.human_review_required),
    approvalStatus: String(row.approval_status),
    modelUsed: String(row.model_used || ''),
    pipelineMeta: JSON.parse(String(row.pipeline_meta_json || '{}')) as Record<string, unknown>,
    submitterName: String(row.submitter_name),
    submitterEmail: String(row.submitter_email),
    submitterDepartment: String(row.submitter_department),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
    citations: evidence.map((ev) => ({
      id: String(ev.id),
      chunkId: ev.chunk_id ? String(ev.chunk_id) : '',
      documentId: String(ev.document_id),
      documentTitle: String(ev.document_title),
      versionNumber: String(ev.version_number),
      pageNumber: Number(ev.page_number),
      clauseReference: String(ev.clause_reference),
      quotedText: String(ev.quoted_text),
      relevanceScore: Number(ev.relevance_score),
      rationale: String(ev.rationale),
    })),
    approval: approval
      ? {
          id: String(approval.id),
          status: String(approval.status),
          reviewerComments: String(approval.reviewer_comments || ''),
          decidedAt: approval.decided_at ? String(approval.decided_at) : null,
          reviewerName: approval.reviewer_name ? String(approval.reviewer_name) : null,
        }
      : null,
  };
}

app.get('/api/assessments/:id', requireAuth, (req: AuthedRequest, res) => {
  const full = loadFullAssessment(String(req.params.id));
  if (!full) {
    res.status(404).json({ error: 'Assessment not found.' });
    return;
  }
  if (req.user!.role !== 'admin' && full.userId !== req.user!.id) {
    res.status(403).json({ error: 'Access denied to this assessment.' });
    return;
  }
  res.json(full);
});

app.get('/api/assessments/:id/pdf', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const full = loadFullAssessment(String(req.params.id));
    if (!full) {
      res.status(404).json({ error: 'Assessment not found.' });
      return;
    }
    if (req.user!.role !== 'admin' && full.userId !== req.user!.id) {
      res.status(403).json({ error: 'Access denied to this report.' });
      return;
    }
    const buffer = await generateAssessmentPdfBuffer({
      ...full,
      evidence: full.citations,
    });
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="POLICYAI-Report-${full.id.slice(0, 8)}.pdf"`);
    res.send(buffer);
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

// Feedback on Assessment
app.post('/api/assessments/:id/feedback', requireAuth, (req: AuthedRequest, res) => {
  try {
    const body = z.object({
      rating: z.enum(['HELPFUL', 'NOT_HELPFUL']),
      issueType: z.enum(['NONE', 'INCORRECT_VERDICT', 'MISSING_EVIDENCE', 'OUTDATED_POLICY', 'UNCLEAR_EXPLANATION']).default('NONE'),
      comments: z.string().trim().max(1500).default(''),
    }).parse(req.body);

    const assessment = db.prepare(`SELECT id, user_id, title FROM assessments WHERE id = ?`).get(String(req.params.id)) as
      | { id: string; user_id: string; title: string }
      | undefined;

    if (!assessment) {
      res.status(404).json({ error: 'Assessment not found.' });
      return;
    }
    if (req.user!.role !== 'admin' && assessment.user_id !== req.user!.id) {
      res.status(403).json({ error: 'Cannot submit feedback on another user assessment.' });
      return;
    }

    const fbId = crypto.randomUUID();
    db.prepare(
      `INSERT INTO feedback (id, assessment_id, user_id, rating, issue_type, comments, review_status, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 'OPEN', ?)`
    ).run(fbId, assessment.id, req.user!.id, body.rating, body.issueType, body.comments, nowIso());

    if (body.rating === 'NOT_HELPFUL' || body.issueType !== 'NONE') {
      notifyAllAdmins(
        'Assessment Feedback Reported',
        `${req.user!.full_name} flagged "${assessment.title}" (${body.issueType}).`,
        'warning',
        'feedback',
        fbId
      );
    }

    logAudit({
      userId: req.user!.id,
      userEmail: req.user!.email,
      action: 'FEEDBACK_SUBMIT',
      entityType: 'feedback',
      entityId: fbId,
      details: `Rating: ${body.rating}, Issue: ${body.issueType} on "${assessment.title}".`,
    });

    res.status(201).json({ id: fbId, success: true });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

// ---------- Policy Document Management (Admin write, authenticated read metadata) ----------

app.get('/api/policies', requireAuth, (req: AuthedRequest, res) => {
  try {
    const search = typeof req.query.search === 'string' ? req.query.search.trim().toLowerCase() : '';
    const category = typeof req.query.category === 'string' && req.query.category !== 'ALL' ? req.query.category : null;

    const clauses: string[] = [];
    const params: Array<string> = [];
    if (category) {
      clauses.push('d.category = ?');
      params.push(category);
    }
    if (search) {
      clauses.push('(LOWER(d.title) LIKE ? OR LOWER(d.description) LIKE ?)');
      params.push(`%${search}%`, `%${search}%`);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = db.prepare(
      `SELECT d.id, d.title, d.category, d.description, d.status, d.current_version_id, d.created_at, d.updated_at,
              v.version_number, v.file_name, v.page_count, v.chunk_count, v.effective_date, v.expiry_date,
              v.processing_status, v.content_sha256, v.change_summary,
              (SELECT COUNT(*) FROM policy_versions pv WHERE pv.document_id = d.id) as version_count
       FROM policy_documents d
       LEFT JOIN policy_versions v ON v.id = d.current_version_id
       ${whereSql}
       ORDER BY d.updated_at DESC`
    ).all(...params) as Array<Record<string, unknown>>;

    const today = new Date().toISOString().slice(0, 10);
    const documents = rows.map((r) => ({
      ...r,
      is_currently_effective:
        r.status === 'active' && r.effective_date
          ? isPolicyVersionEffective(String(r.effective_date), r.expiry_date ? String(r.expiry_date) : null, today)
          : false,
      is_expired: Boolean(r.expiry_date && String(r.expiry_date).slice(0, 10) < today),
    }));

    res.json({ documents });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

app.get('/api/policies/:id', requireAuth, (req: AuthedRequest, res) => {
  const doc = db.prepare(`SELECT * FROM policy_documents WHERE id = ?`).get(String(req.params.id)) as Record<string, unknown> | undefined;
  if (!doc) {
    res.status(404).json({ error: 'Policy document not found.' });
    return;
  }

  const versions = db.prepare(
    `SELECT id, document_id, version_number, file_name, content_sha256, page_count, chunk_count,
            effective_date, expiry_date, is_active, processing_status, change_summary, raw_pages_json, created_at
     FROM policy_versions WHERE document_id = ? ORDER BY created_at DESC`
  ).all(String(req.params.id)) as Array<Record<string, unknown>>;

  res.json({
    document: doc,
    versions: versions.map((v) => ({
      ...v,
      rawPages: JSON.parse(String(v.raw_pages_json || '[]')),
      raw_pages_json: undefined,
    })),
  });
});

app.get('/api/policies/:id/diff', requireAuth, (req: AuthedRequest, res) => {
  const fromId = String(req.query.fromVersionId || '');
  const toId = String(req.query.toVersionId || '');
  const docId = String(req.params.id);

  const fromVer = db.prepare(`SELECT version_number, raw_pages_json FROM policy_versions WHERE id = ? AND document_id = ?`).get(fromId, docId) as
    | { version_number: string; raw_pages_json: string }
    | undefined;
  const toVer = db.prepare(`SELECT version_number, raw_pages_json FROM policy_versions WHERE id = ? AND document_id = ?`).get(toId, docId) as
    | { version_number: string; raw_pages_json: string }
    | undefined;

  if (!fromVer || !toVer) {
    res.status(404).json({ error: 'One or both policy versions were not found.' });
    return;
  }

  const joinPages = (json: string) => {
    const pages = JSON.parse(json || '[]') as Array<{ pageNumber: number; text: string }>;
    return pages.map((p) => `[Page ${p.pageNumber}]\n${p.text}`).join('\n');
  };

  const diff = computeSimpleLineDiff(joinPages(fromVer.raw_pages_json), joinPages(toVer.raw_pages_json));
  res.json({
    fromVersion: fromVer.version_number,
    toVersion: toVer.version_number,
    diff,
  });
});

app.post('/api/policies/upload', requireAuth, requireAdmin, upload.single('file'), async (req: AuthedRequest, res) => {
  try {
    const file = req.file;
    if (!file) {
      res.status(400).json({ error: 'Please select a PDF file to upload.' });
      return;
    }
    if (!isValidPdfBuffer(file.buffer)) {
      res.status(400).json({ error: 'Uploaded file is not a valid PDF document.' });
      return;
    }

    const meta = z.object({
      title: z.string().trim().min(3).max(160),
      category: z.string().trim().min(2).max(80),
      description: z.string().trim().max(500).default(''),
      versionNumber: z.string().trim().min(1).max(32).default('1.0'),
      effectiveDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'Use YYYY-MM-DD format'),
      expiryDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional().or(z.literal('')),
      changeSummary: z.string().trim().max(400).default('Initial upload'),
      documentId: z.string().uuid().optional().or(z.literal('')),
    }).parse(req.body);

    const processed = await extractPdfPages(file.buffer);

    // Duplicate detection by SHA-256 content hash
    const dup = db.prepare(
      `SELECT d.title, v.version_number FROM policy_versions v
       INNER JOIN policy_documents d ON d.id = v.document_id
       WHERE v.content_sha256 = ? AND d.status = 'active'`
    ).get(processed.sha256) as { title: string; version_number: string } | undefined;

    if (dup) {
      res.status(409).json({
        error: `Duplicate PDF detected: identical content already exists in "${dup.title}" (v${dup.version_number}).`,
      });
      return;
    }

    // Store PDF safely with UUID filename inside POLICIES_DIR
    const safeFileName = `${crypto.randomUUID()}.pdf`;
    const targetPath = path.resolve(POLICIES_DIR, safeFileName);
    if (!isPathInsideDir(targetPath, POLICIES_DIR)) {
      res.status(400).json({ error: 'Invalid destination path.' });
      return;
    }
    fs.writeFileSync(targetPath, file.buffer);

    const chunks = chunkPages(processed.pages);
    const embeddings = await embedBatch(chunks.map((c) => `${meta.title} | ${c.sectionTitle}\n${c.content}`));
    const now = nowIso();
    const versionId = crypto.randomUUID();
    let docId = meta.documentId || '';

    if (docId) {
      const existingDoc = db.prepare(`SELECT id FROM policy_documents WHERE id = ?`).get(docId);
      if (!existingDoc) {
        fs.unlinkSync(targetPath);
        res.status(404).json({ error: 'Target policy document for update not found.' });
        return;
      }
      // Deactivate previous active versions while preserving historical references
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
      docId = crypto.randomUUID();
      db.prepare(
        `INSERT INTO policy_documents (id, title, category, description, current_version_id, status, created_by, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?)`
      ).run(docId, meta.title, meta.category, meta.description, versionId, req.user!.id, now, now);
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
      path.basename(file.originalname),
      safeFileName,
      processed.sha256,
      processed.pageCount,
      chunks.length,
      meta.effectiveDate,
      meta.expiryDate || null,
      JSON.stringify(processed.pages),
      req.user!.id,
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
        crypto.randomUUID(),
        docId,
        versionId,
        ch.chunkIndex,
        ch.pageNumber,
        ch.sectionTitle,
        ch.content,
        ch.tokenEstimate,
        vec ? JSON.stringify(vec) : null,
        vec ? GEMINI_EMBEDDING_MODEL : 'bm25-ready',
        now
      );
    });

    const embeddedCount = embeddings.filter(Boolean).length;
    logAudit({
      userId: req.user!.id,
      userEmail: req.user!.email,
      action: meta.documentId ? 'POLICY_UPDATE' : 'POLICY_UPLOAD',
      entityType: 'policy',
      entityId: docId,
      details: `${meta.title} v${meta.versionNumber}: ${processed.pageCount} pages, ${chunks.length} chunks (${embeddedCount} embedded).`,
    });

    notifyAllActiveUsers(
      meta.documentId ? 'Policy Updated' : 'New Policy Published',
      `${meta.title} (v${meta.versionNumber}) is now available in the Policy Library.`,
      'info',
      'policy',
      docId
    );

    res.status(201).json({
      documentId: docId,
      versionId,
      pageCount: processed.pageCount,
      chunkCount: chunks.length,
      embeddedCount,
    });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

app.delete('/api/policies/:id', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
  try {
    const docId = String(req.params.id);
    const doc = db.prepare(`SELECT id, title FROM policy_documents WHERE id = ?`).get(docId) as { id: string; title: string } | undefined;
    if (!doc) {
      res.status(404).json({ error: 'Policy document not found.' });
      return;
    }

    // Delete physical files safely inside POLICIES_DIR
    const versions = db.prepare(`SELECT stored_path FROM policy_versions WHERE document_id = ?`).all(docId) as Array<{ stored_path: string | null }>;
    for (const v of versions) {
      if (v.stored_path) {
        const p = path.resolve(POLICIES_DIR, path.basename(v.stored_path));
        if (isPathInsideDir(p, POLICIES_DIR) && fs.existsSync(p)) {
          fs.unlinkSync(p);
        }
      }
    }

    // Cascades to policy_versions and policy_chunks (vectors)
    db.prepare(`DELETE FROM policy_documents WHERE id = ?`).run(docId);

    logAudit({
      userId: req.user!.id,
      userEmail: req.user!.email,
      action: 'POLICY_DELETE',
      entityType: 'policy',
      entityId: docId,
      details: `Deleted policy "${doc.title}" and all associated vector chunks.`,
    });

    res.json({ success: true });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

// ---------- AI Policy Chatbot ----------

app.get('/api/chat/conversations', requireAuth, (req: AuthedRequest, res) => {
  const convs = db.prepare(
    `SELECT id, title, created_at, updated_at FROM chat_conversations WHERE user_id = ? ORDER BY updated_at DESC LIMIT 50`
  ).all(req.user!.id);
  res.json({ conversations: convs });
});

app.get('/api/chat/conversations/:id/messages', requireAuth, (req: AuthedRequest, res) => {
  const conv = db.prepare(`SELECT id, user_id, title FROM chat_conversations WHERE id = ?`).get(String(req.params.id)) as
    | { id: string; user_id: string; title: string }
    | undefined;
  if (!conv || conv.user_id !== req.user!.id) {
    res.status(404).json({ error: 'Conversation not found.' });
    return;
  }

  const msgs = db.prepare(
    `SELECT id, role, content, citations_json, insufficient_evidence, created_at FROM chat_messages WHERE conversation_id = ? ORDER BY created_at ASC`
  ).all(conv.id) as Array<Record<string, unknown>>;

  res.json({
    conversation: conv,
    messages: msgs.map((m) => ({
      id: String(m.id),
      role: String(m.role),
      content: String(m.content),
      citations: JSON.parse(String(m.citations_json || '[]')),
      insufficientEvidence: Boolean(m.insufficient_evidence),
      createdAt: String(m.created_at),
    })),
  });
});

app.delete('/api/chat/conversations/:id', requireAuth, (req: AuthedRequest, res) => {
  const conv = db.prepare(`SELECT id, user_id FROM chat_conversations WHERE id = ?`).get(String(req.params.id)) as
    | { id: string; user_id: string }
    | undefined;
  if (!conv || conv.user_id !== req.user!.id) {
    res.status(404).json({ error: 'Conversation not found.' });
    return;
  }
  db.prepare(`DELETE FROM chat_conversations WHERE id = ?`).run(conv.id);
  res.json({ success: true });
});

app.post('/api/chat/ask', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const body = z.object({
      conversationId: z.string().uuid().optional().nullable(),
      question: z.string().trim().min(3, 'Enter a policy question').max(2000),
    }).parse(req.body);

    const now = nowIso();
    let convId = body.conversationId || '';
    if (convId) {
      const existing = db.prepare(`SELECT id, user_id FROM chat_conversations WHERE id = ?`).get(convId) as
        | { id: string; user_id: string }
        | undefined;
      if (!existing || existing.user_id !== req.user!.id) {
        res.status(404).json({ error: 'Conversation not found.' });
        return;
      }
    } else {
      convId = crypto.randomUUID();
      const title = body.question.slice(0, 64) + (body.question.length > 64 ? '…' : '');
      db.prepare(`INSERT INTO chat_conversations (id, user_id, title, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`).run(
        convId,
        req.user!.id,
        title,
        now,
        now
      );
    }

    const priorMsgs = db.prepare(
      `SELECT role, content FROM chat_messages WHERE conversation_id = ? ORDER BY created_at DESC LIMIT 6`
    ).all(convId) as Array<{ role: 'user' | 'assistant'; content: string }>;
    priorMsgs.reverse();

    const userMsgId = crypto.randomUUID();
    db.prepare(
      `INSERT INTO chat_messages (id, conversation_id, role, content, citations_json, insufficient_evidence, created_at)
       VALUES (?, ?, 'user', ?, '[]', 0, ?)`
    ).run(userMsgId, convId, body.question, now);

    const reply = await answerPolicyQuestion(body.question, priorMsgs);
    const assistantMsgId = crypto.randomUUID();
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
      userMessage: { id: userMsgId, role: 'user', content: body.question, citations: [], insufficientEvidence: false, createdAt: now },
      assistantMessage: {
        id: assistantMsgId,
        role: 'assistant',
        content: reply.answer,
        citations: reply.citations,
        insufficientEvidence: reply.insufficientEvidence,
        createdAt: replyTime,
      },
    });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

// ---------- Approval Centre (Admin) ----------

app.get('/api/approvals', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
  const status = typeof req.query.status === 'string' && req.query.status !== 'ALL' ? req.query.status : null;
  const rows = db.prepare(
    `SELECT ar.id, ar.assessment_id, ar.status, ar.reviewer_comments, ar.decided_at, ar.created_at,
            a.title, a.category, a.proposed_action, a.description, a.explanation, a.verdict, a.evidence_strength,
            req_u.full_name as requester_name, req_u.email as requester_email, req_u.department as requester_department,
            rev_u.full_name as reviewer_name
     FROM approval_requests ar
     INNER JOIN assessments a ON a.id = ar.assessment_id
     INNER JOIN users req_u ON req_u.id = ar.requested_by
     LEFT JOIN users rev_u ON rev_u.id = ar.reviewer_id
     ${status ? 'WHERE ar.status = ?' : ''}
     ORDER BY CASE WHEN ar.status = 'PENDING' THEN 0 ELSE 1 END, ar.created_at DESC`
  ).all(...(status ? [status] : [])) as Array<Record<string, unknown>>;

  const enriched = rows.map((r) => ({
    ...r,
    evidence: db.prepare(
      `SELECT document_title, version_number, page_number, clause_reference, quoted_text, rationale
       FROM assessment_evidence WHERE assessment_id = ?`
    ).all(String(r.assessment_id)),
  }));

  res.json({ approvals: enriched });
});

app.post('/api/approvals/:id/decide', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
  try {
    const body = z.object({
      decision: z.enum(['APPROVED', 'REJECTED', 'INFO_REQUESTED']),
      comments: z.string().trim().min(3, 'Please provide a reviewer comment explaining the decision').max(1500),
    }).parse(req.body);

    const approvalId = String(req.params.id);
    const reqRow = db.prepare(
      `SELECT ar.id, ar.assessment_id, ar.requested_by, a.title
       FROM approval_requests ar
       INNER JOIN assessments a ON a.id = ar.assessment_id
       WHERE ar.id = ?`
    ).get(approvalId) as { id: string; assessment_id: string; requested_by: string; title: string } | undefined;

    if (!reqRow) {
      res.status(404).json({ error: 'Approval request not found.' });
      return;
    }

    const now = nowIso();
    db.prepare(
      `UPDATE approval_requests SET status = ?, reviewer_id = ?, reviewer_comments = ?, decided_at = ?, updated_at = ? WHERE id = ?`
    ).run(body.decision, req.user!.id, body.comments, now, now, approvalId);

    db.prepare(`UPDATE assessments SET approval_status = ?, updated_at = ? WHERE id = ?`).run(
      body.decision,
      now,
      reqRow.assessment_id
    );

    const label =
      body.decision === 'APPROVED'
        ? 'Approved'
        : body.decision === 'REJECTED'
        ? 'Rejected'
        : 'Additional Information Requested';

    createNotification({
      userId: reqRow.requested_by,
      title: `Proposal ${label}`,
      message: `${req.user!.full_name} reviewed "${reqRow.title}": ${body.comments}`,
      type: body.decision === 'APPROVED' ? 'success' : body.decision === 'REJECTED' ? 'error' : 'warning',
      relatedType: 'assessment',
      relatedId: reqRow.assessment_id,
    });

    logAudit({
      userId: req.user!.id,
      userEmail: req.user!.email,
      action: `APPROVAL_${body.decision}`,
      entityType: 'approval',
      entityId: approvalId,
      details: `Decision on "${reqRow.title}": ${body.comments}`,
    });

    res.json({ success: true, status: body.decision, decidedAt: now });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

// ---------- Admin User Management ----------

app.get('/api/admin/users', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
  const search = typeof req.query.search === 'string' ? req.query.search.trim().toLowerCase() : '';
  const rows = db.prepare(
    `SELECT u.id, u.email, u.full_name, u.department, u.job_title, u.role, u.is_active, u.created_at, u.last_login_at,
            (SELECT COUNT(*) FROM assessments a WHERE a.user_id = u.id) as assessment_count
     FROM users u
     ${search ? 'WHERE LOWER(u.full_name) LIKE ? OR LOWER(u.email) LIKE ? OR LOWER(u.department) LIKE ?' : ''}
     ORDER BY u.created_at DESC`
  ).all(...(search ? [`%${search}%`, `%${search}%`, `%${search}%`] : []));
  res.json({ users: rows });
});

app.patch('/api/admin/users/:id', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
  try {
    const body = z.object({
      role: z.enum(['admin', 'employee']).optional(),
      isActive: z.boolean().optional(),
    }).parse(req.body);

    const targetId = String(req.params.id);
    const target = db.prepare(`SELECT id, email, role, is_active FROM users WHERE id = ?`).get(targetId) as
      | { id: string; email: string; role: string; is_active: number }
      | undefined;

    if (!target) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }

    if (targetId === req.user!.id && body.isActive === false) {
      res.status(400).json({ error: 'You cannot deactivate your own active administrator account.' });
      return;
    }

    const nextRole = body.role ?? target.role;
    const nextActive = body.isActive !== undefined ? (body.isActive ? 1 : 0) : target.is_active;

    // Prevent removing the last active administrator
    if (target.role === 'admin' && (nextRole !== 'admin' || nextActive === 0)) {
      const adminCnt = (db.prepare(`SELECT COUNT(*) as cnt FROM users WHERE role = 'admin' AND is_active = 1`).get() as { cnt: number }).cnt;
      if (adminCnt <= 1) {
        res.status(400).json({ error: 'Cannot remove or deactivate the last active administrator.' });
        return;
      }
    }

    db.prepare(`UPDATE users SET role = ?, is_active = ? WHERE id = ?`).run(nextRole, nextActive, targetId);
    if (nextActive === 0) revokeAllUserSessions(targetId);

    logAudit({
      userId: req.user!.id,
      userEmail: req.user!.email,
      action: 'USER_UPDATE',
      entityType: 'user',
      entityId: targetId,
      details: `Updated ${target.email}: role=${nextRole}, active=${Boolean(nextActive)}.`,
    });

    res.json({ success: true });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

// ---------- Audit Logs & Feedback Review (Admin) ----------

app.get('/api/admin/audit-logs', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
  const action = typeof req.query.action === 'string' && req.query.action !== 'ALL' ? req.query.action : null;
  const search = typeof req.query.search === 'string' ? req.query.search.trim().toLowerCase() : '';
  const clauses: string[] = [];
  const params: Array<string> = [];
  if (action) {
    clauses.push('action = ?');
    params.push(action);
  }
  if (search) {
    clauses.push('(LOWER(details) LIKE ? OR LOWER(COALESCE(user_email, "")) LIKE ?)');
    params.push(`%${search}%`, `%${search}%`);
  }
  const logs = db.prepare(
    `SELECT * FROM audit_logs ${clauses.length ? `WHERE ${clauses.join(' AND ')}` : ''} ORDER BY created_at DESC LIMIT 300`
  ).all(...params);
  res.json({ logs });
});

app.get('/api/admin/feedback', requireAuth, requireAdmin, (_req, res) => {
  const rows = db.prepare(
    `SELECT f.*, a.title as assessment_title, a.verdict as assessment_verdict, u.full_name as user_name, u.email as user_email
     FROM feedback f
     INNER JOIN assessments a ON a.id = f.assessment_id
     INNER JOIN users u ON u.id = f.user_id
     ORDER BY f.created_at DESC`
  ).all();
  res.json({ feedback: rows });
});

app.patch('/api/admin/feedback/:id', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
  try {
    const { status } = z.object({ status: z.enum(['OPEN', 'REVIEWED', 'RESOLVED']) }).parse(req.body);
    db.prepare(`UPDATE feedback SET review_status = ?, reviewed_by = ? WHERE id = ?`).run(
      status,
      req.user!.id,
      String(req.params.id)
    );
    res.json({ success: true });
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

// ---------- Notifications ----------

app.get('/api/notifications', requireAuth, (req: AuthedRequest, res) => {
  const items = db.prepare(
    `SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 50`
  ).all(req.user!.id);
  const unread = (
    db.prepare(`SELECT COUNT(*) as cnt FROM notifications WHERE user_id = ? AND is_read = 0`).get(req.user!.id) as {
      cnt: number;
    }
  ).cnt;
  res.json({ notifications: items, unreadCount: unread });
});

app.post('/api/notifications/:id/read', requireAuth, (req: AuthedRequest, res) => {
  db.prepare(`UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?`).run(String(req.params.id), req.user!.id);
  res.json({ success: true });
});

app.post('/api/notifications/read-all', requireAuth, (req: AuthedRequest, res) => {
  db.prepare(`UPDATE notifications SET is_read = 1 WHERE user_id = ?`).run(req.user!.id);
  res.json({ success: true });
});

// ---------- RAG Architecture Live Telemetry ----------

app.get('/api/architecture/status', requireAuth, (_req, res) => {
  const lastRun = db.prepare(
    `SELECT id, assessment_id, query_text, stages_json, retrieved_chunks_json, duration_ms, created_at
     FROM pipeline_runs ORDER BY created_at DESC LIMIT 1`
  ).get() as Record<string, unknown> | undefined;

  const stats = db.prepare(
    `SELECT
      (SELECT COUNT(*) FROM policy_documents WHERE status = 'active') as activeDocs,
      (SELECT COUNT(*) FROM policy_versions WHERE is_active = 1) as activeVersions,
      (SELECT COUNT(*) FROM policy_chunks c INNER JOIN policy_versions v ON v.id = c.version_id WHERE v.is_active = 1) as activeChunks,
      (SELECT COUNT(*) FROM policy_chunks c INNER JOIN policy_versions v ON v.id = c.version_id WHERE v.is_active = 1 AND c.embedding_json IS NOT NULL) as embeddedChunks`
  ).get() as Record<string, number>;

  res.json({
    models: {
      reasoningModel: GEMINI_MODEL,
      embeddingModel: GEMINI_EMBEDDING_MODEL,
      geminiConfigured: isGeminiConfigured(),
    },
    indexStats: stats,
    lastRun: lastRun
      ? {
          id: String(lastRun.id),
          assessmentId: lastRun.assessment_id ? String(lastRun.assessment_id) : null,
          queryText: String(lastRun.query_text),
          stages: JSON.parse(String(lastRun.stages_json || '[]')),
          retrievedChunks: JSON.parse(String(lastRun.retrieved_chunks_json || '[]')),
          durationMs: Number(lastRun.duration_ms),
          createdAt: String(lastRun.created_at),
        }
      : null,
  });
});

// ---------- Admin Exports (CSV & PDF) ----------

app.get('/api/exports/:dataset/:format', requireAuth, requireAdmin, async (req: AuthedRequest, res) => {
  try {
    const dataset = String(req.params.dataset);
    const format = String(req.params.format);

    let title = '';
    let headers: string[] = [];
    let rows: Array<Array<string>> = [];

    if (dataset === 'assessments') {
      title = 'Assessments Export';
      headers = ['ID', 'Title', 'Category', 'Employee', 'Verdict', 'Evidence', 'Approval Status', 'Date'];
      const data = db.prepare(
        `SELECT a.id, a.title, a.category, u.full_name, a.verdict, a.evidence_strength, a.approval_status, a.created_at
         FROM assessments a INNER JOIN users u ON u.id = a.user_id ORDER BY a.created_at DESC`
      ).all() as Array<Record<string, unknown>>;
      rows = data.map((r) => [
        String(r.id).slice(0, 8), String(r.title), String(r.category), String(r.full_name),
        String(r.verdict), String(r.evidence_strength), String(r.approval_status), String(r.created_at).slice(0, 10),
      ]);
    } else if (dataset === 'policies') {
      title = 'Policy Documents Inventory';
      headers = ['Title', 'Category', 'Version', 'Pages', 'Chunks', 'Effective', 'Expiry', 'Status'];
      const data = db.prepare(
        `SELECT d.title, d.category, v.version_number, v.page_count, v.chunk_count, v.effective_date, v.expiry_date, d.status
         FROM policy_documents d LEFT JOIN policy_versions v ON v.id = d.current_version_id ORDER BY d.updated_at DESC`
      ).all() as Array<Record<string, unknown>>;
      rows = data.map((r) => [
        String(r.title), String(r.category), String(r.version_number ?? ''), String(r.page_count ?? 0),
        String(r.chunk_count ?? 0), String(r.effective_date ?? ''), String(r.expiry_date ?? 'None'), String(r.status),
      ]);
    } else if (dataset === 'approvals') {
      title = 'Approval Records Export';
      headers = ['Title', 'Requester', 'Status', 'Reviewer', 'Comments', 'Decided At'];
      const data = db.prepare(
        `SELECT a.title, u1.full_name as req_name, ar.status, u2.full_name as rev_name, ar.reviewer_comments, ar.decided_at
         FROM approval_requests ar
         INNER JOIN assessments a ON a.id = ar.assessment_id
         INNER JOIN users u1 ON u1.id = ar.requested_by
         LEFT JOIN users u2 ON u2.id = ar.reviewer_id
         ORDER BY ar.created_at DESC`
      ).all() as Array<Record<string, unknown>>;
      rows = data.map((r) => [
        String(r.title), String(r.req_name), String(r.status), String(r.rev_name ?? 'Pending'),
        String(r.reviewer_comments ?? ''), String(r.decided_at ?? '').slice(0, 10),
      ]);
    } else if (dataset === 'audit-logs') {
      title = 'Audit Trail Export';
      headers = ['Timestamp', 'User', 'Action', 'Entity', 'Details'];
      const data = db.prepare(`SELECT created_at, user_email, action, entity_type, details FROM audit_logs ORDER BY created_at DESC LIMIT 500`).all() as Array<Record<string, unknown>>;
      rows = data.map((r) => [
        String(r.created_at).slice(0, 19).replace('T', ' '), String(r.user_email ?? 'system'),
        String(r.action), String(r.entity_type), String(r.details),
      ]);
    } else if (dataset === 'users') {
      title = 'User Activity Export';
      headers = ['Name', 'Email', 'Department', 'Role', 'Status', 'Assessments', 'Last Login'];
      const data = db.prepare(
        `SELECT u.full_name, u.email, u.department, u.role, u.is_active,
                (SELECT COUNT(*) FROM assessments a WHERE a.user_id = u.id) as cnt, u.last_login_at
         FROM users u ORDER BY u.created_at DESC`
      ).all() as Array<Record<string, unknown>>;
      rows = data.map((r) => [
        String(r.full_name), String(r.email), String(r.department), String(r.role),
        r.is_active ? 'Active' : 'Inactive', String(r.cnt), String(r.last_login_at ?? 'Never').slice(0, 10),
      ]);
    } else {
      res.status(400).json({ error: 'Unknown export dataset.' });
      return;
    }

    if (format === 'csv') {
      const csv = buildCsv(headers, rows);
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="POLICYAI-${dataset}.csv"`);
      res.send(csv);
    } else if (format === 'pdf') {
      const pdfBuf = await generateSummaryTablePdfBuffer(title, `Generated ${new Date().toISOString().slice(0, 10)}`, headers, rows);
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="POLICYAI-${dataset}.pdf"`);
      res.send(pdfBuf);
    } else {
      res.status(400).json({ error: 'Unsupported format. Use csv or pdf.' });
    }
  } catch (err) {
    const e = getClientError(err);
    res.status(e.status).json({ error: e.message });
  }
});

// Upload error middleware
app.use((err: Error, _req: Request, res: Response, next: NextFunction) => {
  if (err && (err instanceof multer.MulterError || /PDF/.test(err.message))) {
    res.status(400).json({ error: err.message });
    return;
  }
  next(err);
});

async function startServer() {
  // Mount Vite middleware in dev or serve static dist in production
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.use('/src/assets', express.static(path.resolve(distDir, 'src/assets')));
    app.get(/.*/, (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`POLICYAI server listening on http://localhost:${PORT}`);
    // Seed sample policies in background so first-run RAG works immediately without blocking port binding
    seedSamplePoliciesIfEmpty()
      .then((res) => {
        if (res.seeded) {
          console.log(`Seeded ${res.count} enterprise sample policy documents.`);
        }
      })
      .catch((err) => console.error('Sample policy seed error:', err));
  });
}

startServer().catch((err) => {
  console.error('Failed to start POLICYAI server:', err);
  process.exit(1);
});
