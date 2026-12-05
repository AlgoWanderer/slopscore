import { describe, it, expect } from 'vitest';
import { linkSqlToRequests } from '../review/security/sqlLinks.js';
import { findSecurityIssues } from '../review/security/index.js';
import { checkQuality } from '../review/quality.js';
import { checkHygiene } from '../review/hygiene.js';

const lines = (...l) => l.join('\n');
const medium = (file, line) => ({ ruleId: 'sql-injection', category: 'security', severity: 'medium', file, line, message: '' });

describe('SQL helpers linked to their callers', () => {
  const dao = { path: 'dao/student.py', content: lines('class Student:', '    @staticmethod', '    async def create(conn, name):', '        q = "INSERT INTO s VALUES (\'%s\')" % name', '        await conn.execute(q)') };
  const run = (views) => {
    const f = medium('dao/student.py', 4);
    linkSqlToRequests([f], [dao, views], [dao, views]);
    return f;
  };

  it('raises the finding to critical when a caller in another file passes request data', () => {
    const views = { path: 'views.py', content: lines('async def students(request):', '    data = await request.post()', "    await Student.create(conn, data['name'])") };
    const f = run(views);
    expect(f.severity).toBe('critical');
    expect(f.message).toContain('views.py:3');
  });
  it('stays medium when the value is turned into a number first', () => {
    const views = { path: 'views.py', content: lines('async def students(request):', "    sid = int(request.match_info['id'])", '    await Student.create(conn, sid)') };
    expect(run(views).severity).toBe('medium');
  });
  it('needs the class name for common method names like create', () => {
    const views = { path: 'views.py', content: lines('def save(request):', "    cache.create(conn, request.args['x'])") };
    expect(run(views).severity).toBe('medium');
  });
  it('reads route parameters and OpenAPI handlers as request data', () => {
    const model = { path: 'models/user.py', content: lines('class User:', '    def get_user(username):', '        q = f"SELECT * FROM users WHERE name = \'{username}\'"', '        db.execute(text(q))') };
    const view = { path: 'api/users.py', content: lines('def get_by_username(username):', '    return User.get_user(username)') };
    const spec = { path: 'openapi.yml', content: 'operationId: api.users.get_by_username' };
    const f = medium('models/user.py', 3);
    linkSqlToRequests([f], [model, view], [model, view, spec]);
    expect(f.severity).toBe('critical');
  });
});

describe('fair penalties', () => {
  const py = (code) => checkQuality('app/x.py', code, 'Python').filter((f) => f.ruleId === 'empty-catch').length;
  it('lets code ignore one named Python exception on purpose', () => {
    expect(py(lines('try:', '    x = d[k]', 'except KeyError:', '    pass'))).toBe(0);
    expect(py(lines('try:', '    x = d[k]', 'except Exception:', '    pass'))).toBe(1);
    expect(py(lines('try:', '    x = d[k]', 'except:', '    pass'))).toBe(1);
  });
  it('charges little for a committed .env that holds only placeholders', () => {
    const env = (content) => checkHygiene([{ path: '.env', size: 10 }], [{ path: '.env', content }]).find((f) => f.ruleId === 'env-committed')?.severity;
    expect(env('SECRET_KEY=changethis\nPOSTGRES_PASSWORD=changethis\nDOMAIN=localhost')).toBe('low');
    // Nothing secret-named at all (or only links): plain configuration, no finding.
    expect(env('VITE_API_URL=http://localhost:8000')).toBeUndefined();
    expect(env('PB_OAUTH2_DOCS = "https://pocketbase.io/docs/authentication"')).toBeUndefined();
    expect(env('SECRET_KEY=8f2a9c1e77b04d5e\nDOMAIN=localhost')).toBe('high');
  });
  it('treats sign-up (POST /users taking a password) as public by design', () => {
    const code = lines('router.post("/users", async (req, res) => {', '  const user = await createUser(req.body.user.password);', '});', 'router.post("/items", async (req, res) => {', '  await Item.create({ name: req.body.name });', '});');
    expect(findSecurityIssues([{ path: 'routes.js', content: code }]).filter((f) => f.ruleId === 'route-no-auth').map((f) => f.line)).toEqual([4]);
  });
});
