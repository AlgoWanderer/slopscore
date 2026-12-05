// Checks added from the detection benchmark (bench/): line patterns in every language and template,
// Python SSRF / shell / template injection, JS SSRF and built $where, Go template.HTML.
import { describe, it, expect } from 'vitest';
import { findPatternIssues } from '../review/security/patterns.js';
import { findSecurityIssues } from '../review/security/index.js';

const lines = (...l) => l.join('\n');
const pat = (path, content) => findPatternIssues([{ path, content }]).map((f) => `${f.ruleId}:${f.severity}:${f.line}`);
const sec = (path, content) => findSecurityIssues([{ path, content }]).map((f) => `${f.ruleId}:${f.severity}:${f.line}`);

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
    expect(pat('config.py', lines("SECRET_KEY = os.environ.get('KEY', 'dev')", "SECRET_KEY = 'changethis'"))).toEqual([]);
    // Flask's own config.py shows SECRET_KEY in a docstring example.
    expect(pat('config.py', lines('class Config:', '    """', "    SECRET_KEY = 'development key'", '    """'))).toEqual([]);
    expect(pat('tests/test_app.py', "app.secret_key = 'test'")).toEqual([]);
  });
  it('flags Python XML parsers that load external entities', () => {
    expect(pat('app.py', 'parser.setFeature(feature_external_ges, True)')).toEqual(['xxe:high:1']);
  });
});

describe('ReDoS', () => {
  it('flags a repeated group that holds only a repeated atom', () => {
    expect(pat('profile.js', 'const regexPattern = /([0-9]+)+\\#/;')).toEqual(['redos:low:1']);
    expect(pat('a.js', 'if (/^(\\w+\\s?)*$/.test(x)) {}')).toEqual(['redos:low:1']);
  });
  it('leaves groups with a fixed separator alone', () => {
    expect(pat('headers.ts', 'const NAME = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;')).toEqual([]);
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
  it('flags $where built from values', () => {
    expect(sec('dao.js', 'const q = () => ({ $where: `this.userId == ${id} && this.stocks > ${threshold}` });')).toEqual(['nosql-injection:medium:1']);
    expect(sec('dao.js', "const q = { $where: 'this.a > 1' };")).toEqual([]);
  });
  it('flags Go template.HTML, medium on request data', () => {
    const code = lines('func h(w http.ResponseWriter, r *http.Request) {', '\tterm := r.FormValue("term")', '\tmsg := fmt.Sprintf("<b>%s</b>", term)', '\tdata["term"] = template.HTML(msg)', '\tdata["x"] = template.HTML(other)', '}');
    expect(sec('xss.go', code)).toEqual(['xss:medium:4', 'xss:low:5']);
  });
});
