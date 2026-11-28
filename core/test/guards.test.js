// Login checks are judged by what their code does wherever the review can read it, so renaming
// middleware neither hides a missing check nor fakes one.
import { describe, it, expect } from 'vitest';
import { findSecurityIssues } from '../review/security/index.js';

const lines = (...l) => l.join('\n');
const unguarded = (files) => findSecurityIssues(files).filter((f) => f.ruleId === 'route-no-auth').map((f) => `${f.file}:${f.line}`);

describe('login checks defined in the same file', () => {
  it('judges middleware by its body, not its name', () => {
    const code = lines(
      'function auth(req, res, next) { next(); }', // named like a check, checks nothing
      'function gatekeeper(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }', // odd name, real check
      "router.post('/a', auth, h);",
      "router.post('/b', gatekeeper, h);",
    );
    expect(unguarded([{ path: 'routes.js', content: code }])).toEqual(['routes.js:3']);
  });

  it('follows middleware factories and the variables they are stored in', () => {
    const code = lines(
      "const requireRole = (role) => (req, res, next) => (req.user?.role === role ? next() : res.status(403).end());",
      "const adminOnly = requireRole('admin');",
      "const logRequests = (req, res, next) => { console.info(req.path); next(); };",
      "router.delete('/a', adminOnly, h);",
      "router.put('/b', requireRole('admin'), h);",
      "router.post('/c', logRequests, h);",
    );
    expect(unguarded([{ path: 'routes.js', content: code }])).toEqual(['routes.js:6']);
  });
});

describe('login checks imported from other files', () => {
  const middleware = [
    {
      path: 'src/middleware/auth.js',
      content: 'module.exports = function (req, res, next) { const t = req.headers.authorization; if (!t) return res.status(401).end(); jwt.verify(t, key); next(); };',
    },
    { path: 'src/middleware/noop.js', content: 'exports.protect = (req, res, next) => next();' },
    { path: 'src/middleware/session.js', content: "export function mustBeSignedIn(req, res, next) { if (!req.session.userId) return res.redirect('/login'); next(); }" },
  ];

  it('uses the imported function when it is in the repository', () => {
    const routes = {
      path: 'src/routes.js',
      content: lines(
        "const auth = require('./middleware/auth');",
        "const { protect } = require('./middleware/noop');",
        "const mw = require('./middleware/noop');",
        "import { mustBeSignedIn } from './middleware/session';",
        "router.post('/a', auth, h);",
        "router.post('/b', protect, h);",
        "router.post('/c', mustBeSignedIn, h);",
        "router.post('/d', mw.protect, h);",
      ),
    };
    expect(unguarded([...middleware, routes])).toEqual(['src/routes.js:6', 'src/routes.js:8']);
  });

  it('still goes by name for packages and files it cannot read', () => {
    const routes = {
      path: 'src/routes.js',
      content: lines("const { requireAuth } = require('@clerk/express');", "router.post('/a', requireAuth(), h);", "router.post('/b', passport.authenticate('jwt'), h);", "router.post('/c', ensureAdmin, h);"),
    };
    expect(unguarded([routes])).toEqual([]);
  });

  it('guards a router mounted behind an imported check', () => {
    const files = [
      middleware[0],
      { path: 'src/app.js', content: lines("const auth = require('./middleware/auth');", "const admin = require('./routes/admin');", "app.use('/admin', auth, admin);") },
      { path: 'src/routes/admin.js', content: "router.delete('/users/:id', removeUser);" },
    ];
    expect(unguarded(files)).toEqual([]);
  });
});
