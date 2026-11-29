// The Python and Go security checks, and the note that says how much code got which checks.
import { describe, it, expect } from 'vitest';
import { findSecurityIssues } from '../review/security/index.js';
import { statements } from '../review/security/statements.js';
import { securityCoverage } from '../review/review.js';

const lines = (...l) => l.join('\n');
const found = (files) => findSecurityIssues(files).map((f) => `${f.ruleId}:${f.severity}:${f.line}`);
const py = (content, path = 'app.py') => found([{ path, content }]);
const go = (content) => found([{ path: 'main.go', content }]);

describe('statements', () => {
  it('joins bracketed lines, drops comments and pulls out strings', () => {
    const [first, second] = statements(lines("q = ('SELECT 1 '  # pick", "     'FROM t')", "name = f'hi {user}' + 'x'"), 'python');
    expect(first).toMatchObject({ line: 1, code: 'q = ($S0        $S1)' });
    expect(first.strings.map((s) => s.text)).toEqual(['SELECT 1 ', 'FROM t']);
    expect(second.code).toBe('name = $F0 + $S1');
    const [goStmt] = statements('rows, err := db.Query(`SELECT *\nFROM t`, id) // load', 'go');
    expect(goStmt).toMatchObject({ line: 1, code: 'rows, err := db.Query($S0, id)' });
  });
});

describe('Python', () => {
  it('flags SQL built by string formatting, critical when request data is in it', () => {
    const helper = lines(
      'def create(conn, name):',
      '    q = ("INSERT INTO students (name) "',
      "         \"VALUES ('%(name)s')\" % {'name': name})",
      '    cur.execute(q)',
    );
    expect(py(helper)).toEqual(['sql-injection:medium:4']);
    const view = lines("name = request.args.get('name')", "db.execute(f\"SELECT * FROM users WHERE name = '{name}'\")");
    expect(py(view)).toEqual(['sql-injection:critical:2']);
  });

  it('accepts parameterized queries and SQL kept in fixed text', () => {
    const code = lines(
      "cur.execute('SELECT id FROM students WHERE id = %s', (id_,))",
      "q = 'SELECT id, name FROM students'",
      "q += ' LIMIT %(limit)s'",
      'cur.execute(q, params)',
      "log.info('select a row from the table where it fits %s' % name)",
    );
    expect(py(code)).toEqual([]);
  });

  it('reads SQL variables in order, function by function', () => {
    const code = lines(
      'def get_many(cur, limit):',
      "    q = 'SELECT id, name FROM students'",
      "    q += ' LIMIT %(limit)s'",
      "    cur.execute(q, {'limit': limit})",
      'def create(cur, name):',
      "    q = \"INSERT INTO students (name) VALUES ('%s')\" % name",
      '    cur.execute(q)',
    );
    expect(py(code)).toEqual(['sql-injection:medium:7']);
  });

  it('flags request data reaching a shell', () => {
    expect(py(lines("host = request.form['host']", "os.system('ping -c 1 ' + host)", "os.system('ls')"))).toEqual(['shell-injection:high:2']);
  });

  it('checks Flask and FastAPI routes for a login check', () => {
    const code = lines(
      'from flask_login import login_required',
      "@app.route('/notes', methods=['GET', 'POST'])",
      'def add_note():',
      '    return save()',
      "@app.delete('/notes/<id>')",
      '@login_required',
      'def delete_note(id):',
      '    return remove(id)',
      "@app.get('/me')",
      'def me():',
      '    if not current_user.is_authenticated:',
      '        abort(401)',
      "@app.route('/login', methods=['POST'])",
      'def login():',
      '    pass',
    );
    expect(py(code)).toEqual(['route-no-auth:high:2']);
  });

  it('judges login decorators from the repository by their body', () => {
    const utils = {
      path: 'app/utils.py',
      content: lines(
        'def login_required(f):',
        '    return f',
        'def token_required(f):',
        '    def wrapper(*args, **kwargs):',
        "        if not request.headers.get('Authorization'):",
        "            return jsonify({'error': 'no token'}), 401",
        '        return f(*args, **kwargs)',
        '    return wrapper',
      ),
    };
    const views = {
      path: 'app/views.py',
      content: lines('from .utils import login_required, token_required', "@bp.post('/a')", '@login_required', 'def a():', '    pass', "@bp.post('/b')", '@token_required', 'def b():', '    pass'),
    };
    expect(found([utils, views])).toEqual(['route-no-auth:high:2']);
  });

  it('accepts a view that checks the Authorization header and answers 403', () => {
    const code = lines(
      "@app.route('/fetch/customer', methods=['POST'])",
      'def fetch_customer():',
      "    token = request.headers.get('Authorization')",
      '    if not token:',
      "        return jsonify({'Error': 'Not Authenticated!'}), 403",
    );
    expect(py(code)).toEqual([]);
  });

  it('follows FastAPI dependencies and their aliases to the function that checks the user', () => {
    const deps = {
      path: 'backend/app/api/deps.py',
      content: lines(
        'def get_db():',
        '    yield Session(engine)',
        'def get_current_user(token: TokenDep) -> User:',
        '    payload = jwt.decode(token, settings.SECRET_KEY)',
        '    return load(payload)',
        'def get_current_superuser(current_user: CurrentUser) -> User:',
        '    if not current_user.is_superuser:',
        '        raise HTTPException(status_code=403)',
        'SessionDep = Annotated[Session, Depends(get_db)]',
        'CurrentUser = Annotated[User, Depends(get_current_user)]',
      ),
    };
    const routes = {
      path: 'backend/app/api/routes/items.py',
      content: lines(
        'from app.api.deps import CurrentUser, SessionDep, get_current_superuser',
        "@router.post('/items')",
        'def create_item(*, session: SessionDep, current_user: CurrentUser, item_in: ItemCreate):',
        '    return save(item_in)',
        "@router.post('/admin', dependencies=[Depends(get_current_superuser)])",
        'def admin_only(session: SessionDep):',
        '    pass',
        "@router.post('/open')",
        'def open_route(session: SessionDep):',
        '    pass',
      ),
    };
    expect(found([deps, routes])).toEqual(['route-no-auth:high:8']);
  });

  it('treats a before_request login hook as guarding its blueprint', () => {
    const code = lines('@admin.before_request', 'def check():', '    if not current_user.is_authenticated:', '        abort(403)', "@admin.post('/users')", 'def add_user():', '    pass');
    expect(py(code)).toEqual([]);
  });
});

describe('Go', () => {
  it('flags SQL built with fmt.Sprintf or +, critical when request data is in it', () => {
    const helper = lines('func find(db *sql.DB, name string) {', '\tquery := fmt.Sprintf("SELECT * FROM users WHERE name = \'%s\'", name)', '\trows, err := db.Query(query)', '}');
    expect(go(helper)).toEqual(['sql-injection:medium:3']);
    const handler = lines('name := r.URL.Query().Get("name")', 'db.Exec("DELETE FROM users WHERE name = \'" + name + "\'")');
    expect(go(handler)).toEqual(['sql-injection:critical:2']);
    expect(go('rows, err := db.Query("SELECT * FROM users WHERE id = ?", id)')).toEqual([]);
  });

  it('flags shell commands built from request data', () => {
    const code = lines('host := r.FormValue("host")', 'out, _ := exec.Command("sh", "-c", "ping "+host).Output()', 'exec.Command("ping", host)');
    expect(go(code)).toEqual(['shell-injection:high:2']);
  });
});

describe('security coverage', () => {
  it('says when much of the code only gets the leaked-secret check', () => {
    const mostlyJava = securityCoverage([
      { name: 'Java', lines: 800 },
      { name: 'JavaScript', lines: 200 },
      { name: 'HTML', lines: 5000 },
    ]);
    expect(mostlyJava).toMatchObject({ full: 20, partial: 0, secretsOnly: 80 });
    expect(mostlyJava.note).toMatch(/Java \(80% of the code\)/);
    expect(securityCoverage([{ name: 'TypeScript', lines: 900 }, { name: 'Python', lines: 100 }]).note).toBeNull();
  });
});
