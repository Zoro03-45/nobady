import { useState, useRef, useEffect } from "react";
import Editor from "@monaco-editor/react";
import jsPDF from "jspdf";
import html2canvas from "html2canvas";
import "./App.css";

const BACKEND_URL = "http://localhost:3001";

// Remediation guidance mapping for static rules (frontend-only)
function getRemediation(ruleId) {
  switch (ruleId) {
    case "JS-EVAL":
    case "PY-EVAL":
      return "Avoid eval; use safe parsing or direct logic; never execute untrusted code.";
    case "JS-NEWFUNC":
      return "Avoid dynamic Function constructor; refactor to static functions.";
    case "JS-CHILDPROC":
      return "Validate/sanitize inputs; never pass untrusted data to shell; prefer safe library APIs.";
    case "JS-INNERHTML":
      return "Avoid innerHTML; use DOM APIs or sanitize with a robust library.";
    case "PY-EXEC":
      return "Avoid exec; refactor to explicit logic and functions.";
    case "PY-PICKLE":
      return "Do not load untrusted pickle; use JSON or other safe serialization.";
    case "PY-YAML-LOAD":
      return "Use yaml.safe_load with SafeLoader.";
    case "PY-SUBPROCESS":
      return "Avoid shell=True; pass args as a list and validate them.";
    case "PY-SHELLTRUE":
      return "Remove shell=True; pass arguments as an array to avoid shell injection.";
    case "GO-EXEC":
      return "Do not use exec.Command with untrusted input; validate/sanitize and avoid shell.";
    case "CRYPTO-WEAK":
      return "Use SHA-256 or stronger; for passwords prefer bcrypt/scrypt/Argon2.";
    case "SECRET-HARDCODE":
      return "Move secrets to environment variables or a secret manager; do not commit them.";
    default:
      return "Review and refactor to a safer alternative following best practices.";
  }
}

function App() {
  const editorRef = useRef(null);
  const monacoRef = useRef(null);

  const [code, setCode] = useState("");
  const [filename, setFilename] = useState("");
  const [language, setLanguage] = useState("");
  const [fileObj, setFileObj] = useState(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const [result, setResult] = useState(null);
  const [selectionResult, setSelectionResult] = useState(null);
  const [checklist, setChecklist] = useState([]);

  const monacoLanguage = (lang) => {
    const m = (lang || "").toLowerCase();
    if (m.includes("python")) return "python";
    if (m.includes("typescript")) return "typescript";
    if (m.includes("javascript")) return "javascript";
    if (m.includes("go")) return "go";
    if (m.includes("java")) return "java";
    if (m.includes("c++")) return "cpp";
    if (m === "c") return "c";
    return "plaintext";
  };

  const onEditorMount = (editor, monaco) => {
    editorRef.current = editor;
    monacoRef.current = monaco;
  };

  const handleFileChange = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setFileObj(file);
    setFilename(file.name);
    try {
      const text = await file.text();
      setCode(text);
    } catch {
      setError("Failed to read file");
    }
  };

  const handleAnalyze = async () => {
    setLoading(true);
    setError("");
    setSelectionResult(null);
    try {
      let resp;
      if (fileObj) {
        const fd = new FormData();
        fd.append("file", fileObj);
        if (language) fd.append("language", language);
        resp = await fetch(`${BACKEND_URL}/api/explain`, { method: "POST", body: fd });
      } else {
        resp = await fetch(`${BACKEND_URL}/api/explain`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ code, filename, language })
        });
      }
      if (!resp.ok) {
        const errText = await resp.text();
        throw new Error(errText || `HTTP ${resp.status}`);
      }
      const data = await resp.json();
      setResult(data);
    } catch (err) {
      setError(err?.message || "Analyze failed");
    } finally {
      setLoading(false);
    }
  };

  const handleExplainSelection = async () => {
    setError("");
    if (!editorRef.current) return;
    const editor = editorRef.current;
    const sel = editor.getSelection();
    if (!sel) {
      setError("No selection in editor");
      return;
    }
    const model = editor.getModel();
    const selectedText = model.getValueInRange(sel);
    if (!selectedText || selectedText.trim().length === 0) {
      setError("Selection is empty");
      return;
    }
    setLoading(true);
    try {
      const resp = await fetch(`${BACKEND_URL}/api/explain`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: selectedText, filename: filename ? `${filename}#selection` : "snippet", language })
      });
      if (!resp.ok) {
        const errText = await resp.text();
        throw new Error(errText || `HTTP ${resp.status}`);
      }
      const data = await resp.json();
      setSelectionResult(data);
    } catch (err) {
      setError(err?.message || "Explain selection failed");
    } finally {
      setLoading(false);
    }
  };

  const addFindingToChecklist = (f) => {
    setChecklist((prev) => {
      if (prev.find((x) => x.id === f.id)) return prev;
      return [...prev, { id: f.id, title: f.title, ruleId: f.ruleId, severity: f.severity, line: f.line, description: f.description }];
    });
  };

  const removeChecklistItem = (id) => {
    setChecklist((prev) => prev.filter((x) => x.id !== id));
  };

  const jumpToLine = (line) => {
    if (!editorRef.current) return;
    editorRef.current.revealLineInCenter(line);
    editorRef.current.setPosition({ lineNumber: line, column: 1 });
    editorRef.current.focus();
  };

  const exportPdf = async () => {
    const reportEl = document.getElementById("report-root");
    if (!reportEl) return;
    const canvas = await html2canvas(reportEl, { scale: 2 });
    const imgData = canvas.toDataURL("image/png");
    const pdf = new jsPDF({ orientation: "p", unit: "pt", format: "a4" });
    const pageWidth = pdf.internal.pageSize.getWidth();
    const pageHeight = pdf.internal.pageSize.getHeight();
    const imgWidth = pageWidth;
    const imgHeight = (canvas.height * imgWidth) / canvas.width;
    let y = 0;
    if (imgHeight <= pageHeight) {
      pdf.addImage(imgData, "PNG", 0, 0, imgWidth, imgHeight);
    } else {
      let remainingHeight = imgHeight;
      const pageCanvasHeight = pageHeight;
      while (remainingHeight > 0) {
        pdf.addImage(imgData, "PNG", 0, y, imgWidth, imgHeight);
        remainingHeight -= pageCanvasHeight;
        if (remainingHeight > 0) {
          pdf.addPage();
          y = 0;
        }
      }
    }
    pdf.save(filename ? `${filename}-analysis.pdf` : "code-analysis.pdf");
  };

  useEffect(() => {
    // Clear selection result when code changes
    setSelectionResult(null);
  }, [code]);

  return (
    <div className="container">
      <header className="header">
        <h1>Secure Code Explainer</h1>
        <div className="header-actions">
          <input type="file" onChange={handleFileChange} />
          <input
            type="text"
            placeholder="Filename (optional)"
            value={filename}
            onChange={(e) => setFilename(e.target.value)}
          />
          <select value={language} onChange={(e) => setLanguage(e.target.value)}>
            <option value="">Auto-detect</option>
            <option value="Python">Python</option>
            <option value="JavaScript">JavaScript</option>
            <option value="TypeScript">TypeScript</option>
            <option value="Go">Go</option>
            <option value="Java">Java</option>
            <option value="C">C</option>
            <option value="C++">C++</option>
          </select>
          <button className="primary" onClick={handleAnalyze} disabled={loading}>
            {loading ? "Analyzing..." : "Analyze"}
          </button>
          <button onClick={handleExplainSelection} disabled={loading}>
            Explain Selection
          </button>
          <button onClick={exportPdf} disabled={!result}>
            Export PDF
          </button>
        </div>
        {error ? <div className="error">{error}</div> : null}
      </header>

      <main className="main">
        <section className="editor-section">
          <Editor
            height="50vh"
            defaultLanguage={monacoLanguage(language)}
            value={code}
            onChange={(v) => setCode(v ?? "")}
            onMount={onEditorMount}
            options={{
              fontSize: 14,
              minimap: { enabled: false },
              wordWrap: "on",
              scrollBeyondLastLine: false
            }}
          />
        </section>

        <section className="results-section" id="report-root">
          {!result ? (
            <div className="placeholder">Upload or paste code, then click Analyze to see explanations and findings.</div>
          ) : (
            <div className="results-grid">
              <div className="panel">
                <h2>TL;DR</h2>
                <div className="panel-body">{result.summary || "No summary"}</div>
              </div>
              <div className="panel">
                <h2>Detailed</h2>
                <div className="panel-body pre-wrap">{result.explanation || "No explanation"}</div>
              </div>
              <div className="panel">
                <h2>Line-by-line Findings</h2>
                <div className="panel-body">
                  {Array.isArray(result.findings) && result.findings.length > 0 ? (
                    <ul className="findings-list">
                      {result.findings.map((f) => (
                        <li key={f.id} className="finding-item">
                          <div className="finding-header">
                            <span className={`chip severity-${(f.severity || "").toLowerCase()}`}>{f.severity}</span>
                            <span className="chip rule">{f.ruleId}</span>
                            <span className="line">Line {f.line}</span>
                          </div>
                          <div className="finding-title">{f.title}</div>
                          <div className="finding-desc">{f.description}</div>
                          <div className="finding-remediation">Remediation: {getRemediation(f.ruleId)}</div>
                          <div className="finding-actions">
                            <button onClick={() => jumpToLine(f.line)}>Jump to line</button>
                            <button onClick={() => addFindingToChecklist(f)}>Add to Checklist</button>
                          </div>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <div>(No static findings)</div>
                  )}
                </div>
              </div>
              <div className="panel">
                <h2>Provenance</h2>
                <div className="panel-body chips">
                  {Array.isArray(result.provenance) && result.provenance.length > 0 ? (
                    result.provenance.map((p, idx) => (
                      <span key={`${p.id}-${idx}`} className="chip provenance">
                        {p.source}: {p.ruleId} @{p.line}
                      </span>
                    ))
                  ) : (
                    <span className="chip">StaticRule none</span>
                  )}
                </div>
              </div>
              <div className="panel">
                <h2>Remediation Checklist</h2>
                <div className="panel-body">
                  {checklist.length === 0 ? (
                    <div>No items yet. Add findings to build a checklist.</div>
                  ) : (
                    <ul className="checklist">
                      {checklist.map((c) => (
                        <li key={c.id} className="checklist-item">
                          <input type="checkbox" />
                          <div className="checklist-info">
                            <div className="checklist-title">[{c.ruleId}] {c.title} (Line {c.line})</div>
                            <div className="checklist-desc">{c.description}</div>
                          </div>
                          <button className="link" onClick={() => removeChecklistItem(c.id)}>Remove</button>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
              {selectionResult ? (
                <div className="panel">
                  <h2>Explain Selection</h2>
                  <div className="panel-body">
                    <div className="panel-subtitle">TL;DR</div>
                    <div className="panel-body-sub">{selectionResult.summary || "No summary"}</div>
                    <div className="panel-subtitle">Detailed</div>
                    <div className="panel-body-sub pre-wrap">{selectionResult.explanation || "No explanation"}</div>
                  </div>
                </div>
              ) : null}
            </div>
          )}
        </section>
      </main>

      <footer className="footer">
        <div className="roadmap">
          <h2>Roadmap</h2>
          <ul>
            <li>Prototype upload → language detection → AST extraction → LLM summary for single files.</li>
            <li>Integrate Semgrep rules + show findings in UI.</li>
            <li>Repo scanning, dependency scanning, auth & storage.</li>
            <li>Ongoing: Improve rules, add sandboxed dynamic analysis, team features.</li>
          </ul>
        </div>
      </footer>
    </div>
  );
}

export default App;
