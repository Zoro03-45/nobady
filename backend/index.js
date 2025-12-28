const express = require('express');
const cors = require('cors');
const multer = require('multer');
let OpenAI;
try {
  OpenAI = require('openai');
} catch (e) {
  OpenAI = null;
}

const app = express();
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024 } });

// CORS for local dev frontend
app.use(cors({ origin: 'http://localhost:5173' }));
app.use(express.json({ limit: '2mb' }));

// Health endpoint
app.get('/health', (req, res) => {
  res.json({ status: 'ok', ts: new Date().toISOString() });
});

// Simple language detection by filename/heuristics
function detectLanguage(filename, code) {
  if (filename) {
    const lower = filename.toLowerCase();
    if (lower.endsWith('.py')) return 'Python';
    if (lower.endsWith('.js')) return 'JavaScript';
    if (lower.endsWith('.jsx')) return 'JavaScript';
    if (lower.endsWith('.ts') || lower.endsWith('.tsx')) return 'TypeScript';
    if (lower.endsWith('.go')) return 'Go';
    if (lower.endsWith('.rb')) return 'Ruby';
    if (lower.endsWith('.java')) return 'Java';
    if (lower.endsWith('.c')) return 'C';
    if (lower.endsWith('.cpp') || lower.endsWith('.cc') || lower.endsWith('.cxx')) return 'C++';
  }
  // Heuristic fallback
  const src = (code || '').toString();
  if (/def\s+\w+\(/.test(src)) return 'Python';
  if (/function\s+\w+\(|=>\s*\{/.test(src)) return 'JavaScript';
  if (/package\s+main|func\s+\w+\(/.test(src)) return 'Go';
  return 'Unknown';
}

// Minimal static checks (regex-based) for MVP
function runStaticChecks(code, lang) {
  const lines = code.split(/\r?\n/);
  const findings = [];
  const pushFinding = (ruleId, title, description, severity, lineIdx, match) => {
    findings.push({
      id: `${ruleId}-${lineIdx + 1}`,
      ruleId,
      title,
      description,
      severity,
      line: lineIdx + 1,
      match,
      source: 'StaticRule',
      confidence: 'High'
    });
  };

  const checkLine = (i, ln) => {
    const l = ln;
    if (lang === 'JavaScript' || lang === 'TypeScript' || lang === 'Unknown') {
      if (/\beval\s*\(/.test(l)) pushFinding('JS-EVAL', 'Use of eval', 'Use of eval can lead to code injection.', 'High', i, l.trim());
      if (/new\s+Function\s*\(/.test(l)) pushFinding('JS-NEWFUNC', 'Dynamic Function constructor', 'Dynamic code execution is risky.', 'High', i, l.trim());
      if (/child_process\.(exec|execSync|spawn)\s*\(/.test(l)) pushFinding('JS-CHILDPROC', 'Child process execution', 'Spawning shell commands can be dangerous if inputs are untrusted.', 'Medium', i, l.trim());
      if (/innerHTML\s*=/.test(l)) pushFinding('JS-INNERHTML', 'innerHTML assignment', 'Direct innerHTML assignment risks XSS if content is untrusted.', 'Medium', i, l.trim());
    }
    if (lang === 'Python') {
      if (/\beval\s*\(/.test(l)) pushFinding('PY-EVAL', 'Use of eval', 'Use of eval can lead to code injection.', 'High', i, l.trim());
      if (/\bexec\b\s*\(/.test(l)) pushFinding('PY-EXEC', 'Use of exec', 'Dynamic code execution is risky.', 'High', i, l.trim());
      if (/pickle\s*\.\s*loads\s*\(/.test(l)) pushFinding('PY-PICKLE', 'Untrusted pickle loads', 'Deserializing untrusted data with pickle is unsafe.', 'High', i, l.trim());
      if (/yaml\s*\.\s*load\s*\(/.test(l)) pushFinding('PY-YAML-LOAD', 'yaml.load without SafeLoader', 'Use yaml.safe_load to avoid arbitrary code execution.', 'High', i, l.trim());
      if (/subprocess\s*\.\s*Popen\s*\(|subprocess\s*\.\s*call\s*\(/.test(l)) pushFinding('PY-SUBPROCESS', 'Subprocess execution', 'Launching processes can be dangerous if inputs are untrusted; avoid shell=True.', 'Medium', i, l.trim());
      if (/shell\s*=\s*True/.test(l)) pushFinding('PY-SHELLTRUE', 'shell=True', 'Using shell=True increases risk of command injection.', 'High', i, l.trim());
    }
    if (lang === 'Go') {
      if (/exec\.Command\s*\(/.test(l)) pushFinding('GO-EXEC', 'Command execution', 'Executing commands with user input can be risky.', 'Medium', i, l.trim());
    }
    // General weak crypto indicators
    if (/md5|sha1/i.test(l)) pushFinding('CRYPTO-WEAK', 'Weak hash function', 'MD5/SHA-1 are considered weak; prefer SHA-256 or stronger.', 'Medium', i, l.trim());
    // Possible secrets
    if (/(api_?key|secret|password)\s*[:=]\s*['\"]\w+/i.test(l)) pushFinding('SECRET-HARDCODE', 'Hardcoded secret', 'Avoid hardcoding secrets; use env vars or vault.', 'High', i, l.trim());
  };

  lines.forEach((ln, i) => checkLine(i, ln));
  return findings;
}

function buildPrompt({ language, filename, code, findings }) {
  const findingsStr = findings.map(f => `- ${f.ruleId} at line ${f.line}: ${f.title}`).join('\n');
  const provenanceStr = findings.map(f => `${f.ruleId} (StaticRule)`).join(', ');
  const header = 'You are a security-aware code explainer. Do NOT provide steps to exploit vulnerabilities.';
  const task = [
    '1) Provide a short (2-3 sentence) plain-English summary of what this code does.',
    '2) Provide a step-by-step explanation of the control flow (2-6 bullets).',
    '3) List any potentially dangerous or suspicious constructs found (source: static analyzer).',
    '4) For each issue, provide safe remediation guidance that a developer can apply.',
    '5) Provide confidence level (High / Medium / Low) for each claim and the provenance (e.g., "StaticRule", "AST analysis").'
  ].join('\n');

  return `${header}\n\nInput:\n- Language: ${language}\n- File: ${filename || 'snippet'}\n- Static findings (preliminary):\n${findingsStr || '(none)'}\n\nCode:\n\n${code}\n\nTask:\n${task}\n\nProvenance to include: ${provenanceStr || 'StaticRule none'}`;
}

async function callLLM(prompt) {
  const apiKey = process.env.OPENAI_API_KEY;
  if (!apiKey || !OpenAI) {
    return {
      summary: 'LLM not configured. Provide OPENAI_API_KEY to enable explanations.',
      fullText: 'Static findings are provided. Without LLM, this is a basic MVP response.'
    };
  }
  try {
    const client = new OpenAI({ apiKey });
    const resp = await client.chat.completions.create({
      model: 'gpt-4o-mini',
      messages: [{ role: 'user', content: prompt }],
      temperature: 0.2
    });
    const content = resp?.choices?.[0]?.message?.content || '';
    // Try to split into sections heuristically
    return {
      summary: content.split('\n').slice(0, 3).join(' '),
      fullText: content
    };
  } catch (err) {
    return {
      summary: 'LLM call failed; returning static findings only.',
      fullText: `Error: ${err?.message || 'unknown error'}`
    };
  }
}

// Main explanation endpoint
app.post('/api/explain', upload.single('file'), async (req, res) => {
  try {
    let code = '';
    let filename = undefined;
    if (req.file) {
      filename = req.file.originalname;
      code = req.file.buffer.toString('utf-8');
    } else if (typeof req.body?.code === 'string') {
      code = req.body.code;
      filename = req.body.filename || undefined;
    }

    if (!code || code.trim().length === 0) {
      return res.status(400).json({ error: 'No code provided. Upload a file or send { code } in JSON body.' });
    }

    const language = req.body.language || detectLanguage(filename, code);
    const findings = runStaticChecks(code, language);
    const prompt = buildPrompt({ language, filename, code, findings });
    const llm = await callLLM(prompt);

    const provenance = findings.map(f => ({ id: f.id, source: f.source, ruleId: f.ruleId, line: f.line, confidence: f.confidence }));

    res.json({
      language,
      filename: filename || null,
      summary: llm.summary,
      explanation: llm.fullText,
      findings,
      provenance,
      audit: { generatedAt: new Date().toISOString(), rulesVersion: 'mvp-0.1' }
    });
  } catch (e) {
    res.status(500).json({ error: 'Internal error', detail: e?.message || String(e) });
  }
});

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => {
  console.log(`Backend server listening on http://localhost:${PORT}`);
});