// Checks added from the detection benchmark (bench/): line patterns in every language and template,
// Python SSRF / shell / template injection, JS SSRF and built $where, Go template.HTML.
import { describe, it, expect } from 'vitest';
import { findPatternIssues } from '../review/security/patterns.js';
import { findSecurityIssues } from '../review/security/index.js';

const lines = (...l) => l.join('\n');
const pat = (path, content) => findPatternIssues([{ path, content }]).map((f) => `${f.ruleId}:${f.severity}:${f.line}`);
// Route login checks are tested in guards.test.js; the snippets here are bare routes on purpose.
const sec = (path, content) => findSecurityIssues([{ path, content }]).filter((f) => f.ruleId !== 'route-no-auth').map((f) => `${f.ruleId}:${f.severity}:${f.line}`);

describe('weak password hashing', () => {
  it('flags md5 and sha1 over a password in any language', () => {
    expect(pat('dao/user.py', "return self.pwd_hash == md5(password.encode('utf-8')).hexdigest()")).toEqual(['weak-password-hash:high:1']);
    expect(pat('user.go', 'pass := Md5Sum(r.FormValue("password"))')).toEqual(['weak-password-hash:high:1']);
    expect(pat('auth.js', "const h = crypto.createHash('sha1').update(password).digest('hex');")).toEqual(['weak-password-hash:high:1']);
  });
  it('leaves other hashing and breach-list lookups alone', () => {
    expect(pat('cache.py', 'key = hashlib.md5(url.encode()).hexdigest()')).toEqual([]);
    expect(pat('pwned.js', "const h = createHash('sha1').update(password).digest('hex'); // HIBP range query")).toEqual([]);
    expect(pat('user.py', 'hashed = bcrypt.hashpw(password, bcrypt.gensalt())')).toEqual([]);
  });
  it('keeps Python line numbers right after a multi-line string', () => {
    expect(pat('app.py', lines("t = '''<html>", '<h3>%s</h3>', "</html>''' % x", 'h = hashlib.md5(password).hexdigest()'))).toEqual(['weak-password-hash:high:4']);
  });
});

describe('templates and escaping', () => {
  it('flags auto-escaping turned off in code', () => {
    expect(pat('server.js', 'swig.setDefaults({ autoescape: false });')).toEqual(['xss:medium:1']);
    expect(pat('app.py', 'aiohttp_jinja2.setup(app, loader=loader, autoescape=False)')).toEqual(['xss:medium:1']);
  });
  it('flags unescaped template output, medium when it looks like user text', () => {
    expect(pat('views/products.ejs', 'Results for <%- output.searchTerm %>')).toEqual(['xss:medium:1']);
    expect(pat('templates/a.html', '<div>{{ bio|safe }}</div>')).toEqual(['xss:low:1']);
  });
  it('leaves includes, layout slots and escaped output alone', () => {
    expect(pat('views/a.ejs', lines("<%- include('header') %>", '<%- body %>', '<%= user.name %>'))).toEqual([]);
  });
});

describe('cookies, JWTs, keys, XXE', () => {
  it('flags readable session cookies', () => {
    expect(pat('session.go', '\t\tHttpOnly: false,')).toEqual(['insecure-cookie:medium:1']);
    expect(pat('settings.py', 'SESSION_COOKIE_HTTPONLY = False')).toEqual(['insecure-cookie:medium:1']);
  });
  it('flags JWTs decoded without a signature check', () => {
    expect(pat('app.py', 'decoded = jwt.decode(token, verify = False)')).toEqual(['jwt-unverified:high:1']);
    expect(pat('app.py', 'decoded = jwt.decode(token, key, algorithms=["HS256"])')).toEqual([]);
  });
  it('flags signing keys in code, not ones read from the environment or announced placeholders', () => {
    expect(pat('app.py', lines("app.secret_key = 'F12Zr47j'", "app.config['SECRET_KEY_HMAC'] = 'secret'"))).toEqual(['signing-key-hardcoded:high:1', 'signing-key-hardcoded:high:2']);
    expect(pat('server.js', lines("const session = require('express-session');", "app.use(session({ secret: 'keyboard cat' }));"))).toEqual(['signing-key-hardcoded:high:2']);
    expect(pat('config.py', "SECRET_KEY = 'changethis'")).toEqual([]);
    // A fallback in the code is a lead (low, no points): it only bites when the variable is not set.
    expect(pat('config.py', "SECRET_KEY = os.environ.get('KEY', 'dev')")).toEqual(['signing-key-hardcoded:low:1']);
    expect(pat('config.js', '  jwtSecret: process.env.JWT_SECRET || "jwt-super-secret",')).toEqual(['signing-key-hardcoded:low:1']);
    expect(pat('config.py', "vuln_app.app.config['SECRET_KEY'] = 'random'")).toEqual(['signing-key-hardcoded:high:1']);
    // Flask's own config.py shows SECRET_KEY in a docstring example.
    expect(pat('config.py', lines('class Config:', '    """', "    SECRET_KEY = 'development key'", '    """'))).toEqual([]);
    expect(pat('tests/test_app.py', "app.secret_key = 'test'")).toEqual([]);
  });
  it('flags Python XML parsers that load external entities', () => {
    expect(pat('app.py', 'parser.setFeature(feature_external_ges, True)')).toEqual(['xxe:high:1']);
  });
});

describe('passwords stored as typed', () => {
  const user = (line) => ({ path: 'models/user.py', content: lines('class User(db.Model):', '    def __init__(self, username, password):', `        ${line}`) });
  it('flags a stored password field when nothing in the repository hashes passwords', () => {
    expect(findPatternIssues([user('self.password = password')]).map((f) => `${f.ruleId}:${f.line}`)).toEqual(['plaintext-password:3']);
  });
  it('stays quiet when the repository hashes passwords anywhere', () => {
    const auth = { path: 'auth.py', content: lines('from werkzeug.security import generate_password_hash', 'h = generate_password_hash(pw)') };
    expect(findPatternIssues([user('self.password = password'), auth])).toEqual([]);
  });
  it('ignores password fields outside database code (an HTTP client, say)', () => {
    expect(findPatternIssues([{ path: 'auth.py', content: lines('class HTTPBasicAuth:', '    def __init__(self, username, password):', '        self.password = password') }])).toEqual([]);
    expect(findPatternIssues([{ path: 'lib/axios.js', content: lines('const instance = axios.create(config);', 'const auth = {', '  password: config.password,', '};') }])).toEqual([]);
  });
  it('knows pwdlib, and reads `password: str` in Python as a type', () => {
    const model = { path: 'app/models.py', content: lines('class UserCreate(SQLModel):', '    password: str', 'session.add(user)') };
    expect(findPatternIssues([model])).toEqual([]);
    const sec = { path: 'app/security.py', content: 'return password_hash.hash(password)' };
    expect(findPatternIssues([user('self.password = password'), sec])).toEqual([]);
  });
  it('does not count hashing shown in tutorial HTML', () => {
    const page = { path: 'views/tutorial/a2.html', content: '<pre>bcrypt.genSaltSync()</pre>' };
    expect(findPatternIssues([user('self.password = password'), page]).map((f) => f.ruleId)).toEqual(['plaintext-password']);
  });
  it('does not count hashing that is only in a comment', () => {
    const dao = lines('const bcrypt = require("bcrypt-nodejs"); const user = {', '  userName,', '  password //received from request param', '  /* Fix: password: bcrypt.hashSync(password, bcrypt.genSaltSync()) */', '};', 'usersCol.insertOne(user);');
    expect(findPatternIssues([{ path: 'app/data/user-dao.js', content: dao }]).map((f) => `${f.ruleId}:${f.line}`)).toEqual(['plaintext-password:3']);
  });
});

describe('ReDoS', () => {
  it('flags a repeated group that holds only a repeated atom', () => {
    expect(pat('profile.js', 'const regexPattern = /([0-9]+)+\\#/;')).toEqual(['redos:low:1']);
    expect(pat('a.js', 'if (/^(\\w+\\s?)*$/.test(x)) {}')).toEqual(['redos:low:1']);
  });
  it('leaves groups with a fixed separator alone', () => {
    expect(pat('headers.ts', 'const NAME = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;')).toEqual([]);
    expect(pat('a.js', 'const LIST = /^(\\s*,\\s*)+$/;')).toEqual([]);
  });
  it('reads Python regexes too, with overlapping classes in the group', () => {
    expect(pat('users.py', "m = re.search(r'^([0-9a-zA-Z]([-.\\w]*[0-9a-zA-Z])*@{1})$', email)")).toEqual(['redos:low:1']);
  });
  it('flags Flask debug mode', () => {
    expect(pat('app.py', "app.run(host='0.0.0.0', port=5000, debug=True)")).toEqual(['debug-mode:medium:1']);
    expect(pat('app.py', 'app.run(debug=False)')).toEqual([]);
  });
  it('ignores commented-out code', () => {
    expect(pat('a.js', lines('/*', '  cookie: { httpOnly: false }', '*/', '// const r = /(a+)+/;'))).toEqual([]);
  });
});

describe('request data reaching risky calls', () => {
  it('flags SSRF in Python and JS, but not a fixed host', () => {
    expect(sec('app.py', lines('def f():', "    url = request.form.get('url')", '    r = requests.get(url)'))).toEqual(['ssrf:high:3']);
    expect(sec('app.py', lines('def f():', "    r = requests.get(f'https://api.example.com/v1/{request.args[\"id\"]}')"))).toEqual([]);
    expect(sec('research.js', lines('exports.f = (req, res) => {', '  const url = req.query.url + req.query.symbol;', '  needle.get(url, () => {});', '};'))).toEqual(['ssrf:high:3']);
    expect(sec('a.js', lines('exports.f = (req, res) => {', '  fetch(`https://api.example.com/${req.query.id}`);', '};'))).toEqual([]);
  });
  it('flags subprocess with shell=True on request data', () => {
    const code = lines('def f():', "    domain = request.form.get('domain')", "    command = f'dig {domain}'", '    p = subprocess.Popen(', '        command, shell=True)');
    expect(sec('app.py', code)).toEqual(['shell-injection:high:4']);
  });
  it('flags template injection: critical with request data, high when only formatted', () => {
    const code = lines(
      'def pnf(e):',
      "    template = '''<h3>%s</h3>''' % request.url",
      '    return render_template_string(template)',
      'def err(e):',
      "    t = '<h3>%s</h3>' % str(e)",
      '    return render_template_string(t)',
      'def ok():',
      "    return render_template_string('<p>{{ x }}</p>', x=1)",
    );
    expect(sec('app.py', code)).toEqual(['template-injection:critical:3', 'template-injection:high:6']);
  });
  it('flags SQL built from values at medium, but not from constants or cleaned values', () => {
    expect(sec('db.js', lines('function login(u, p) {', '  return pool.query("SELECT * FROM users WHERE username = \'" + u + "\'");', '}'))).toEqual(['sql-injection:medium:2']);
    // A long + chain keeps its SQL text visible however deep the expression is.
    const long = lines('function login(u, p) {', '  const q = "SELECT * FROM users WHERE username = \'" + u + "\' AND password = \'" + p + "\'";', '  return pool.query(q);', '}');
    expect(sec('db.js', long)).toEqual(['sql-injection:medium:3']);
    expect(sec('db.js', 'pool.query(`SELECT * FROM ${TABLE} WHERE id = $1`, [id]);')).toEqual([]);
    expect(sec('db.js', 'pool.query(`SELECT * FROM ${this.table} WHERE n = ${Number(n)}`);')).toEqual([]);
  });
  it('flags path traversal through path.join, but not basename or sendFile with a root', () => {
    const route = (body) => sec('r.js', lines('router.get("/d", (req, res) => {', '  const name = req.query.file;', body, '});'));
    expect(route('  fs.readFile(path.join(DIR, name), () => {});')).toEqual(['path-traversal:high:3']);
    expect(route('  fs.readFile(path.join(DIR, path.basename(req.query.file)), () => {});')).toEqual([]);
    expect(route('  res.sendFile(name, { root: DIR });')).toEqual([]);
  });
  it('flags regexes and deep merges fed by the request', () => {
    expect(sec('t.js', 'router.post("/r", (req, res) => { const re = new RegExp(req.body.pattern); });')).toEqual(['redos:medium:1']);
    expect(sec('t.js', 'router.post("/r", (req, res) => { new RegExp(escapeRegExp(req.body.q)); });')).toEqual([]);
    expect(sec('a.js', 'router.post("/p", (req, res) => { merge(prefs, req.body || {}); });')).toEqual(['prototype-pollution:medium:1']);
  });
  it('flags the whole body saved to a record as a lead', () => {
    expect(sec('a.js', 'router.post("/p", async (req, res) => { await db.updateProfile(req.session.userId, req.body); });')).toEqual(['mass-assignment:low:1']);
    expect(sec('a.js', 'router.post("/p", async (req, res) => { await User.create({ name: req.body.name }); });')).toEqual([]);
  });
  it('reads a NoSQL filter kept in a variable, and accepts $eq', () => {
    const route = (body) => sec('s.js', lines('router.post("/f", async (req, res) => {', body, '});'));
    expect(route('  const filter = { origin: req.body.tags }; await col.find(filter);')).toEqual(['nosql-injection:high:2']);
    expect(route('  const query = {}; if (req.query.o) query.origin = req.query.o; await col.find(query);')).toEqual(['nosql-injection:high:2']);
    expect(route('  await User.findOne({ email: { $eq: req.body.email } });')).toEqual([]);
  });
  it('flags $where built from values', () => {
    expect(sec('dao.js', 'const q = () => ({ $where: `this.userId == ${id} && this.stocks > ${threshold}` });')).toEqual(['nosql-injection:medium:1']);
    expect(sec('dao.js', "const q = { $where: 'this.a > 1' };")).toEqual([]);
  });
  it('flags Go template.HTML, medium on request data', () => {
    const code = lines('func h(w http.ResponseWriter, r *http.Request) {', '\tterm := r.FormValue("term")', '\tmsg := fmt.Sprintf("<b>%s</b>", term)', '\tdata["term"] = template.HTML(msg)', '\tdata["x"] = template.HTML(other)', '}');
    expect(sec('xss.go', code)).toEqual(['xss:medium:4', 'xss:low:5']);
  });
});
