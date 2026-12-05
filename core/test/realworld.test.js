// False alarms found by scoring well-kept real-world apps (memos, miniflux, mealie, paperless,
// uptime-kuma, umami, bakerydemo...): each test pins the safe pattern and, where it matters, the
// unsafe one next to it.
import { describe, it, expect } from 'vitest';
import { findSecurityIssues } from '../review/security/index.js';
import { findPatternIssues } from '../review/security/patterns.js';
import { reviewRepo } from '../review/review.js';

const lines = (...l) => l.join('\n');
const sql = (path, content) => findSecurityIssues([{ path, content }]).filter((f) => f.ruleId === 'sql-injection').map((f) => `${f.severity}:${f.line}`);
const security = (files) => {
  const r = reviewRepo({ files, entries: files.map((f) => ({ path: f.path, size: f.content.length, binary: false, read: true })) });
  return r.categories.find((c) => c.id === 'security').findings.map((f) => `${f.ruleId}:${f.severity}:${f.file}`);
};

describe('query builders that collect placeholders', () => {
  it('accepts Go conditions with placeholders joined into the SQL', () => {
    const go = lines(
      'func (d *DB) Find(ctx context.Context, find *Find) error {',
      '\twhere, args := []string{"1 = 1"}, []any{}',
      '\tif find.ID != nil {',
      '\t\twhere, args = append(where, "id = "+placeholder(len(args)+1)), append(args, *find.ID)',
      '\t}',
      '\twhere = append(where, fmt.Sprintf("status = $%d", len(args)+1))',
      '\trows, err := d.db.QueryContext(ctx, "SELECT id FROM memo WHERE "+strings.Join(where, " AND "), args...)',
      '\treturn err',
      '}',
    );
    expect(sql('store/memo.go', go)).toEqual([]);
  });
  it('still flags a condition that carries a value', () => {
    const go = lines(
      'func (d *DB) Find(ctx context.Context, name string) error {',
      '\twhere := []string{"1 = 1"}',
      '\twhere = append(where, "name = \'"+name+"\'")',
      '\trows, err := d.db.QueryContext(ctx, "SELECT id FROM memo WHERE "+strings.Join(where, " AND "))',
      '\treturn err',
      '}',
    );
    expect(sql('store/memo.go', go)).toEqual(['medium:4']);
  });
  it('follows builder fields across methods and helpers in other files of the package', () => {
    const builder = lines(
      'func (e *Builder) WithID(id int) *Builder {',
      '\te.conditions = append(e.conditions, "e.id = $"+strconv.Itoa(len(e.args)+1))',
      '\treturn e',
      '}',
      'func (e *Builder) buildCondition() string {',
      '\treturn strings.Join(e.conditions, " AND ")',
      '}',
      'func (e *Builder) Count() error {',
      '\tquery := "SELECT count(*) FROM entries e WHERE " + e.buildCondition()',
      '\treturn e.db.QueryRow(query, e.args...).Scan(&n)',
      '}',
    );
    expect(sql('storage/builder.go', builder)).toEqual([]);
    const helper = { path: 'store/helpers.go', content: lines('func inClause(values []int) (string, []any) {', '\tlist := make([]string, 0, len(values))', '\tfor range values {', '\t\tlist = append(list, "?")', '\t}', '\treturn "(" + strings.Join(list, ", ") + ")", nil', '}') };
    const user = { path: 'store/user.go', content: lines('func (d *DB) Delete(ids []int) error {', '\tclause, args := inClause(ids)', '\t_, err := d.db.Exec("DELETE FROM user WHERE id IN "+clause, args...)', '\treturn err', '}') };
    expect(findSecurityIssues([helper, user]).filter((f) => f.ruleId === 'sql-injection')).toEqual([]);
  });
  it('accepts Python table-name constants and ORM table names', () => {
    const py = lines('TABLE = "vec_chunks"', 'def drop(conn, ids):', '    conn.executemany("DELETE FROM " + TABLE + " WHERE id = ?", ids)', 'def count(session):', '    session.execute(sa.text(f"SELECT id FROM {Recipe.__tablename__}"))');
    expect(sql('app/store.py', py)).toEqual([]);
  });
  it('leaves database migrations alone', () => {
    const code = lines('def upgrade():', '    session.execute(f"UPDATE {table} SET x = 1")');
    expect(security([{ path: 'app/alembic/versions/0001_init.py', content: code }])).toEqual([]);
    expect(security([{ path: 'app/store.py', content: code }])).toEqual(['sql-injection:medium:app/store.py']);
  });
});

describe('login checks in FastAPI class-based views', () => {
  it('counts a dependency declared on a base class in another module', () => {
    const base = { path: 'app/routes/_base/controllers.py', content: lines('from app.deps import get_admin_user', 'class BaseAdminController:', '    user = Depends(get_admin_user)') };
    const init = { path: 'app/routes/_base/__init__.py', content: 'from .controllers import *' };
    const deps = { path: 'app/deps.py', content: lines('def get_admin_user(token):', '    if not token:', '        raise HTTPException(status_code=403)') };
    const view = { path: 'app/routes/backups.py', content: lines('from app.routes._base import BaseAdminController', 'router = APIRouter()', '@controller(router)', 'class Backups(BaseAdminController):', '    @router.delete("/{name}")', '    def delete(self, name):', '        remove(name)') };
    const plain = { path: 'app/routes/open.py', content: lines('router = APIRouter()', 'class Open:', '    @router.delete("/{name}")', '    def delete(self, name):', '        remove(name)') };
    const routes = findSecurityIssues([base, init, deps, view, plain]).filter((f) => f.ruleId === 'route-no-auth').map((f) => f.file);
    expect(routes).toEqual(['app/routes/open.py']);
  });
});

describe('routes and templates that never reach users', () => {
  it('skips routes registered only in development, and first-run setup', () => {
    const js = lines('const app = express();', 'app.use(session({ secret: process.env.S }));', 'app.get("/me", requireLogin, h);', 'if (isDevEnv()) {', '  app.post("/test-webhook", h);', '}', 'app.post("/setup-database", h);', 'app.post("/notes", h);');
    expect(findSecurityIssues([{ path: 'server.js', content: js }]).filter((f) => f.ruleId === 'route-no-auth').map((f) => f.line)).toEqual([8]);
  });
  it('does not treat plain-text email templates as HTML', () => {
    expect(findPatternIssues([{ path: 'templates/emails/alert-body-text.html', content: '{{ message|safe }}' }])).toEqual([]);
    expect(findPatternIssues([{ path: 'templates/registration/password_reset_email.html', content: '{% autoescape off %}' }])).toEqual([]);
    expect(findPatternIssues([{ path: 'templates/emails/alert-body-html.html', content: '{{ message|safe }}' }]).length).toBe(1);
  });
  it('treats a Jinja environment for file names or prompts as text, not HTML', () => {
    const sev = (content) => findPatternIssues([{ path: 'app/render.py', content }]).map((f) => f.severity);
    expect(sev('env = Environment(loader=loader, autoescape=False)')).toEqual(['low']);
    expect(sev('env = Environment(loader=FileSystemLoader("templates/html"), autoescape=False)')).toEqual(['medium']);
  });
  it('does not mistake knex query-builder filters for NoSQL injection', () => {
    const js = lines('router.post("/login", async (req, res) => {', '  const { username } = req.body;', '  const users = await knex("user").where({ username }).select("id");', '});');
    expect(findSecurityIssues([{ path: 'auth.js', content: js }]).filter((f) => f.ruleId === 'nosql-injection')).toEqual([]);
  });
});

describe('values that only look like secrets', () => {
  it('ignores labels, route keys, paths, password hashes and self-describing fallbacks', () => {
    const ts = lines(
      "export const messages = { password: 'label.password', changePassword: 'label.change-password' };",
      "export const routes = { forgotPassword: '/api/users/forgot-password' };",
      "export const ops = { 'POST /api/me/password': 'updateMyPassword' };",
      "const SYSTEM_PASSWORD_HASH = '$2b$10$BUli0c.muyCW1ErNJc3jL.vFRFtFJWrT8/GcR4A.sUdCznaXiqFXa';",
      'const sessionPassword = process.env.SESSION_PASSWORD || "password-with-at-least-32-characters";',
      "const TOKEN_IDENTIFIER = 'organisation-account-link';",
    );
    expect(security([{ path: 'src/constants.ts', content: ts }])).toEqual([]);
  });
  it('treats Maps keys as public-by-design, but keeps other Google keys critical', () => {
    const key = 'AIzaSyD31CT9P9KxvNUJOwDq2kcFEIG8ADgaFgw';
    expect(security([{ path: 'settings.py', content: `GOOGLE_MAP_API_KEY = "${key}"` }])).toEqual(['secret-possible:medium:settings.py']);
    expect(security([{ path: 'settings.py', content: `GEMINI_API_KEY = "${key}"` }])).toEqual(['secret-hardcoded:critical:settings.py']);
  });
  it('ignores access key ids inside links and compose defaults where the password is the user name', () => {
    const html = '<a href="https://www.amazon.com/dp/B004?SubscriptionId=AKIAJM3KU4TPIXE245JA&tag=x">pan</a>';
    expect(security([{ path: 'src/page.html', content: html }])).toEqual([]);
    expect(security([{ path: 'docker-compose.yaml', content: '# SHIORI_DATABASE_URL: mysql://shiori:shiori@(mariadb)/shiori' }])).toEqual([]);
  });
  it('ignores signing keys in settings used only by tests or CI', () => {
    expect(security([{ path: 'app/settings/ci.py', content: 'SECRET_KEY = "CISECRETKEYIGUESS"' }])).toEqual([]);
    expect(security([{ path: 'app/settings/base.py', content: 'SECRET_KEY = "c6u0-9c!7nilj_ysatsda0(f@e_2mws2f!6m0n"' }])).toEqual(['signing-key-hardcoded:high:app/settings/base.py']);
  });
});
