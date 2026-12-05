// Request data in Python handlers that arrives as parameters (FastAPI, Flask, Django views,
// GraphQL resolvers), and the sinks found missing on held-out vulnerable apps (python-insecure-app,
// Damn Vulnerable GraphQL Application, vuln_django_play).
import { describe, it, expect } from 'vitest';
import { findSecurityIssues } from '../review/security/index.js';
import { linkSqlToRequests } from '../review/security/sqlLinks.js';
import { reviewRepo } from '../review/review.js';
import { isTestFile } from '../review/source.js';

const lines = (...l) => l.join('\n');
const issues = (path, content) => findSecurityIssues([{ path, content }]).map((f) => `${f.ruleId}:${f.severity}:${f.line}`);

describe('handler parameters are request data', () => {
  it('FastAPI query parameters reaching a template source', () => {
    const py = lines('from jinja2 import Template', '@app.get("/")', 'async def hello(name: str = "x"):', '    content = f"<h1>Hello, {name}!</h1>"', '    return Template(content).render()');
    expect(issues('app/main.py', py)).toContain('template-injection:critical:5');
  });
  it('only inside the handler: the same name elsewhere is not request data', () => {
    const py = lines('from jinja2 import Template', 'def page(name):', '    content = f"<h1>{name}</h1>"', '    return Template(content).render()');
    expect(issues('app/main.py', py)).toContain('template-injection:high:4');
  });
  it('Django view path parameters formatted into an HttpResponse', () => {
    const py = lines('def results(request, question_id):', '    response = "Results of question %s."', '    return HttpResponse(response % question_id)');
    expect(issues('polls/views.py', py)).toEqual(['xss:medium:3']);
    expect(issues('polls/helpers.py', py)).toEqual([]);
  });
  it('a whole SQL query taken from the request', () => {
    const py = lines('def run(request):', "    sql = request.GET['sql']", '    cursor.execute(sql)', "    cursor.execute('SELECT 1 WHERE id = %s', (request.GET['id'],))");
    expect(issues('polls/views.py', py)).toEqual(['sql-injection:critical:3']);
  });
  it('SQLAlchemy text() conditions built with %', () => {
    const py = lines('def resolve_pastes(self, info, filter=None):', '    return q.filter(text("title = \'%s\' or content = \'%s\'" % (filter, filter)))');
    expect(issues('core/views.py', py)).toEqual(['sql-injection:critical:2']);
  });
  it('a Flask view returning request data in an f-string, but not __repr__', () => {
    const py = lines('from flask import Flask, request', '@app.route("/hi")', 'def hi():', '    return f"<p>{request.args.get(\'n\')}</p>"', 'class Ctx:', '    def __repr__(self):', '        return f"<Ctx {request.url}>"');
    expect(issues('app.py', py)).toEqual(['xss:medium:4']);
  });
});

describe('shell helpers linked to their callers', () => {
  it('raises os.popen(cmd) in a helper when a GraphQL mutation passes its argument in', () => {
    const helpers = { path: 'core/helpers.py', content: lines('import os', 'def run_cmd(cmd):', '    return os.popen(cmd).read()') };
    const views = { path: 'core/views.py', content: lines('class ImportPaste(graphene.Mutation):', "  def mutate(self, info, host='pastebin.com', path='/'):", "    url = 'http://{}{}'.format(host, path)", "    cmd = helpers.run_cmd(f'curl --insecure {url}')") };
    const findings = findSecurityIssues([helpers, views]).filter((f) => f.ruleId === 'shell-injection');
    expect(findings.map((f) => f.severity)).toEqual(['low']);
    linkSqlToRequests(findings, [helpers, views], [helpers, views]);
    expect(findings[0].severity).toBe('high');
    expect(findings[0].message).toContain('core/views.py:4');
  });
});

describe('Python and Go secrets stored under secret names', () => {
  const security = (path, content) => reviewRepo({ files: [{ path, content }], entries: [{ path, size: content.length, binary: false, read: true }] })
    .categories.find((c) => c.id === 'security').findings.map((f) => `${f.ruleId}:${f.severity}`);
  it('flags a random-looking token, not a short or wordy value', () => {
    expect(security('app/config.py', 'SUPER_SECRET_TOKEN = "5u93R53Cr3tT0k3n"  # FIXME')).toEqual(['secret-possible:medium']);
    expect(security('app/config.py', lines('DB_PASSWORD = "postgres"', 'API_TOKEN_NAME = "x-api-token-header"'))).toEqual([]);
    expect(security('internal/config.go', 'var cfg = Config{Password: "Xk29!mQz7vLp", Host: "db"}')).toEqual(['secret-possible:medium']);
  });
});

describe('smaller fixes', () => {
  it("counts Django's tests.py as a test file", () => {
    expect(isTestFile('polls/tests.py')).toBe(true);
    expect(isTestFile('polls/latest/views.py')).toBe(false);
  });
  it('does not read a SQLAlchemy session.delete(item) as an outgoing request', () => {
    const py = lines('@router.delete("/{id}")', 'def delete_item(session: SessionDep, id: int):', '    item = session.get(Item, id)', '    session.delete(item)', '    session.commit()');
    expect(issues('app/api/routes/items.py', py).filter((f) => f.startsWith('ssrf'))).toEqual([]);
  });
});
