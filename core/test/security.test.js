import { describe, it, expect } from 'vitest';
import { findSecurityIssues } from '../review/security/index.js';
import { entropy, redact, findKeysInText } from '../review/security/secrets.js';
import { isPublicPath, moduleFiles } from '../review/security/routes.js';

const scan = (content, path = 'server.js') => findSecurityIssues([{ path, content }]);
const rules = (content, path) => scan(content, path).map((f) => `${f.ruleId}:${f.line}`);
const lines = (...l) => l.join('\n');

// Built at runtime so this test file does not contain key-shaped text itself.
const STRIPE = 'sk_' + 'live_' + 'Xq7Lm2Pz9Rt4Vb8Nc3Kd6Wf1';

describe('secrets', () => {
  it('finds keys in known formats anywhere in a string', () => {
    expect(rules(`const stripe = require('stripe')('${STRIPE}');`)).toEqual(['secret-hardcoded:1']);
    expect(rules(`const url = \`https://api.x.com?key=${STRIPE}&id=\${id}\`;`)).toEqual(['secret-hardcoded:1']);
  });

  it('finds strings stored under secret-sounding names', () => {
    const code = lines("const dbPassword = 'Kx82!mzq';", "config.jwtSecret = 'a9F2kL0pQ7wE3rT6';", "const secret = process.env.SESSION_SECRET || 'fallback-secret-1';", "jwt.sign(payload, 'hunter2hunter2');");
    expect(rules(code)).toEqual(['secret-hardcoded:1', 'secret-hardcoded:2', 'secret-hardcoded:3', 'secret-hardcoded:4']);
  });

  it('ignores placeholders, env lookups, short or low-entropy values under weak names, and public keys', () => {
    const code = lines(
      "const password = process.env.PASSWORD;",
      "const apiKey = 'your-api-key-here';",
      "const token = 'abcabcabcabcabcabc';",
      "const publicKey = 'pk_9f8e7d6c5b4a39281';",
      "const passwordField = 'password';",
      "const tokenUrl = 'https://auth.example.org/token';",
    );
    expect(rules(code)).toEqual([]);
  });

  it('redacts the value in the snippet', () => {
    const [f] = scan(`const key = '${STRIPE}';`);
    expect(f.snippet).not.toContain(STRIPE);
    expect(redact('a SECRETVALUE b', 'SECRETVALUE')).toBe('a SE…[redacted] b');
  });

  it('reads key formats from plain text and from code it cannot parse', () => {
    expect(findKeysInText('config.yml', `stripe: ${STRIPE}\nname: app\n`).map((f) => f.line)).toEqual([1]);
    expect(rules(`const = = '${STRIPE}' (((`)).toEqual(['secret-hardcoded:1']);
  });

  it('measures entropy', () => {
    expect(entropy('aaaa')).toBe(0);
    expect(entropy('abcd')).toBe(2);
  });
});

describe('injection', () => {
  it('flags SQL built from request data, directly or through a variable', () => {
    const code = lines(
      "app.get('/u', (req, res) => {",
      "  const sql = \"SELECT * FROM users WHERE name = '\" + req.query.name + \"'\";",
      '  db.query(sql);',
      '  db.query(`DELETE FROM posts WHERE id = ${req.params.id}`);',
      "  db.query('SELECT * FROM users WHERE id = ?', [req.params.id]);",
      '  db.query(`SELECT * FROM t WHERE id = ${Number(req.params.id)}`);',
      '});',
    );
    expect(scan(code).filter((f) => f.ruleId === 'sql-injection').map((f) => [f.line, f.severity])).toEqual([[3, 'critical'], [4, 'critical']]);
  });

  it('flags MongoDB filters an attacker can turn into operators', () => {
    const code = lines(
      'async function login(req, res) {',
      '  const { email, password } = req.body;',
      '  await User.findOne({ email, password });',
      '  await User.find(req.query);',
      '  await User.findOne({ email: String(req.body.email) });',
      '  await Post.findOne({ slug: req.params.slug });',
      '  await Product.findAll({ where: { name: req.body.name } });',
      '  await Item.find({ $where: "this.owner == \'" + req.body.owner + "\'" });',
      '}',
    );
    expect(scan(code).filter((f) => f.ruleId === 'nosql-injection').map((f) => [f.line, f.severity])).toEqual([[3, 'high'], [4, 'high'], [8, 'critical']]);
  });

  it('flags shell commands built from request data, only for child_process', () => {
    const code = lines(
      "const { exec } = require('child_process');",
      "app.post('/ping', auth, (req, res) => exec('ping -c 1 ' + req.body.host));",
      "app.post('/re', auth, (req, res) => /x/.exec(req.body.text));",
    );
    expect(rules(code)).toEqual(['shell-injection:2']);
    expect(rules("import cp from 'node:child_process';\nrouter.post('/x', auth, (req) => cp.execSync(`ls ${req.query.dir}`));")).toEqual(['shell-injection:2']);
  });

  it('flags node-serialize unserialize', () => {
    const code = lines("const serialize = require('node-serialize');", "app.post('/load', auth, (req) => serialize.unserialize(req.cookies.profile));");
    expect(scan(code).map((f) => [f.ruleId, f.severity])).toEqual([['unsafe-deserialize', 'critical']]);
  });
});

describe('routes without a login check', () => {
  it('flags data-changing routes as high and, in an app with logins, reads as low', () => {
    const code = lines("app.post('/api/orders', createOrder);", "app.get('/api/orders', listOrders);", "app.get('/api/me', requireAuth, me);");
    expect(scan(code).map((f) => [f.line, f.severity, f.message.split(' ').slice(0, 2).join(' ')])).toEqual([
      [1, 'high', 'POST /api/orders'],
      [2, 'low', 'GET /api/orders'],
    ]);
  });

  it('treats reads as public in an app with no logins at all, but still flags writes', () => {
    const code = lines("app.get('/api/leaderboard', board);", "app.get('/{*splat}', page);", "app.post('/api/scans', startScan);");
    expect(rules(code)).toEqual(['route-no-auth:3']);
  });

  it('accepts route middleware, an earlier router.use, inline checks and same-file guard functions', () => {
    const code = lines(
      'function mustLogin(req, res, next) { if (!req.user) return res.status(401).end(); next(); }',
      "router.post('/a', requireAuth, h);",
      "router.post('/b', mustLogin, h);",
      "router.post('/c', (req, res) => { if (!req.user) return res.sendStatus(401); });",
      "router.route('/d').post(passport.authenticate('jwt'), h);",
      'router.use(verifyToken);',
      "router.delete('/e', h);",
    );
    expect(rules(code)).toEqual([]);
  });

  it('does not treat sessions, csrf or mounted routers as login checks', () => {
    const code = lines("app.use(session({ secret: process.env.S }));", "app.use('/auth', authRouter);", "app.post('/notes', h);");
    expect(rules(code)).toEqual(['route-no-auth:3']);
  });

  it('skips public pages and follows routers mounted behind a login in another file', () => {
    const files = [
      { path: 'src/app.js', content: "const admin = require('./routes/admin');\napp.use('/admin', requireAdmin, admin);\napp.post('/login', login);\n" },
      { path: 'src/routes/admin.js', content: "router.delete('/users/:id', removeUser);\n" },
      { path: 'src/routes/open.js', content: "router.delete('/files/:id', removeFile);\n" },
    ];
    expect(findSecurityIssues(files).map((f) => `${f.file}:${f.line}`)).toEqual(['src/routes/open.js:1']);
    expect(isPublicPath('/api/auth/callback', 'get')).toBe(true);
    expect(isPublicPath('*path', 'all')).toBe(true);
    expect(isPublicPath('/api/items', 'post')).toBe(false);
    expect(moduleFiles('src/app.js', './routes/admin')).toContain('src/routes/admin.js');
  });
});

describe('IDOR', () => {
  const header = "router.use(auth);\n// req.user is set by auth\n";

  it('flags records loaded by a request id with no ownership check', () => {
    const code = header + lines('router.get("/notes/:id", async (req, res) => res.json(await Note.findById(req.params.id)));', 'router.post("/notes/:id", async (req, res) => Note.findOne({ where: { id: req.body.id } }));');
    expect(scan(code).map((f) => `${f.ruleId}:${f.line}`)).toEqual(['idor-suspect:3', 'idor-suspect:4']);
  });

  it('accepts handlers that tie the record to the user, and apps without logins', () => {
    const owned = header + 'router.get("/notes/:id", async (req, res) => res.json(await Note.findOne({ _id: req.params.id, owner: req.user.id })));';
    expect(scan(owned)).toEqual([]);
    expect(scan('app.get("/scans/:id", async (req, res) => res.json(await Scan.findById(req.params.id)));').filter((f) => f.ruleId === 'idor-suspect')).toEqual([]);
  });
});

describe('languages', () => {
  it('reads TypeScript and TSX', () => {
    const ts = "import { Router } from 'express';\nconst router: Router = Router();\nrouter.post('/items', async (req: Request, res: Response) => { await Item.find(req.body as any); });\n";
    expect(rules(ts, 'src/items.ts').sort()).toEqual(['nosql-injection:3', 'route-no-auth:3']);
    const tsx = `export const A = () => <div data-k={'${STRIPE}'} />;\n`;
    expect(rules(tsx, 'src/A.tsx')).toEqual(['secret-hardcoded:1']);
  });
});

describe('code evaluation, XXE and redirects', () => {
  it('flags math.js / vm evaluating request data, XXE-enabled XML parsing and open redirects', () => {
    const code = lines(
      "app.post('/calc', auth, (req, res) => res.send(mathjs.eval(req.body.eqn)));",
      "app.post('/xml', auth, (req, res) => libxmljs.parseXmlString(req.body.xml, { noent: true }));",
      "app.get('/go', (req, res) => res.redirect(req.query.url));",
      "app.get('/home', (req, res) => res.redirect('/app?tab=' + req.query.tab));",
      "app.post('/safe', auth, (req, res) => libxmljs.parseXmlString(req.body.xml));",
    );
    expect(scan(code).filter((f) => f.ruleId !== 'route-no-auth').map((f) => [f.ruleId, f.severity, f.line])).toEqual([
      ['eval-call', 'critical', 1],
      ['xxe', 'critical', 2],
      ['open-redirect', 'medium', 3],
    ]);
  });
});
