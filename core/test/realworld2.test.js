// False alarms found on a third held-out batch of well-kept apps (writefreely, CTFd, flaskbb,
// thelounge, bookwyrm, mongo-express). Each case is cut down from the real code.
import { describe, it, expect } from 'vitest';
import { findSecurityIssues } from '../review/security/index.js';
import { reviewRepo } from '../review/review.js';
import { scoreFindings } from '../review/rubric.js';

const lines = (...l) => l.join('\n');
const issues = (files) => findSecurityIssues(files.map(([path, content]) => ({ path, content }))).map((f) => `${f.ruleId}:${f.severity}:${f.file}:${f.line}`);
const security = (path, content) => reviewRepo({ files: [{ path, content }], entries: [{ path, size: content.length, binary: false, read: true }] })
  .categories.find((c) => c.id === 'security').findings.map((f) => `${f.ruleId}:${f.severity}`);

describe('fixed SQL in Go', () => {
  it('follows package constants from another file and fixed-argument helpers', () => {
    const consts = lines('package app', 'const (', '\tpostCols = "id, slug, title"', ')');
    const db = lines('package app', 'func (db *datastore) GetPost(id string) {', '\tdb.QueryRow("SELECT "+postCols+" FROM posts WHERE id = ? AND created > "+db.dateSub(3, "HOUR"), id)', '}');
    expect(issues([['posts.go', consts], ['database.go', db]])).toEqual([]);
  });
  it('treats a lookup in a fixed table as fixed text', () => {
    const go = lines('package app', 'func (db *datastore) Prop(property string) {', '\tsel := map[string]string{"views": "view_count AS views"}', '\tq, ok := sel[property]', '\tif !ok {', '\t\treturn', '\t}', '\tdb.QueryRow("SELECT "+q+" FROM posts")', '}');
    expect(issues([['database.go', go]])).toEqual([]);
  });
});

describe('Python templates and queries', () => {
  it('does not call a template read from a file request data, even when the request picked the file', () => {
    const py = lines('@admin.route("/admin/plugins/<plugin>")', 'def plugin(plugin):', '    config_html = open(', '        os.path.join(root, "plugins", plugin, "config.html")', '    ).read()', '    return render_template_string(config_html)');
    expect(issues([['admin/__init__.py', py]]).filter((f) => f.startsWith('template'))).toEqual([]);
  });
  it('does not read a SQLAlchemy statement as a whole query from the request', () => {
    const py = lines('from flask import request', 'def get():', '    term = request.args.get("q")', '    stmt = sa.select(User).where(User.name == term)', '    return db.session.execute(stmt)');
    expect(issues([['user/views.py', py]])).toEqual([]);
  });
});

describe('path checks in JavaScript', () => {
  it('accepts a request value matched against an anchored pattern first', () => {
    const js = lines('app.get("/uploads/:name", (req, res) => {', '  const name = req.params.name;', '  const nameRegex = /^[0-9a-f]{16}$/;', '  if (!nameRegex.test(name)) {', '    return res.status(404).send("Not found");', '  }', '  return res.sendFile(path.join(uploadPath, name));', '});');
    expect(issues([['server/uploader.js', js]])).toEqual([]);
    expect(issues([['server/uploader.js', js.replace('/^[0-9a-f]{16}$/', '/^[\\w.]+$/')]])).toHaveLength(1);
  });
  it('accepts a request value found in a list of known files', () => {
    const js = lines('app.get("/packages/:filename", (req, res) => {', '  const fileName = req.params.filename;', '  if (!packages.getFiles().includes(`pkg/${fileName}`)) {', '    return res.status(404).send("Not found");', '  }', '  return res.sendFile(path.join(packagePath, fileName));', '});');
    expect(issues([['server/server.js', js]])).toEqual([]);
  });
});

describe('secrets that are not there', () => {
  it('skips a connection string whose password is filled in from settings', () => {
    expect(security('app/settings.py', 'REDIS_URL = f"redis://:{REDIS_PASSWORD}@{REDIS_HOST}:6379/0"')).toEqual([]);
  });
  it('skips the name of the environment variable that holds a secret', () => {
    expect(security('config.default.js', "const basicAuthPassword = 'ME_CONFIG_BASICAUTH_PASSWORD';")).toEqual([]);
  });
  it('skips a signing key that is one character repeated', () => {
    expect(security('app/config.py', 'class TestingConfig:\n    SECRET_KEY = "AAAAAAAAAAAAAAAAAAAA"')).toEqual([]);
  });
  it('skips committed webpack output', () => {
    const js = '/******/ (function(modules) { // webpackBootstrap\neval("__webpack_require__(1)");';
    expect(security('static/js/pages/main.dev.js', js)).toEqual([]);
  });
});

describe('scoring', () => {
  it('caps the cost of SQL glued from values with no sign of user data at 9', () => {
    const finding = (line) => ({ ruleId: 'sql-injection', category: 'security', severity: 'medium', file: 'db.go', line, message: '' });
    const result = scoreFindings([1, 2, 3, 4, 5].map(finding), { sourceLines: 1000 });
    expect(result.categories.find((c) => c.id === 'security').penalty).toBe(9);
  });
});
