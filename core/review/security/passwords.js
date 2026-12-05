// Passwords saved exactly as typed. Judged for the whole repository: when its code stores a
// password field in a database and nothing anywhere in it hashes passwords (bcrypt, argon2,
// scrypt, PBKDF2, framework helpers), the stored password is the plain text.
import { languageOf, VENDORED, MINIFIED, isNonProduction } from '../source.js';

// A call that hashes passwords somewhere in the code. Importing a hasher is not enough: NodeGoat
// requires bcrypt and only calls it in commented-out "fix" code.
const HASHING = /\b(?:bcrypt|bcryptjs|argon2|scrypt)\w*\.\w+\s*\(|\b(?:hashpw|generate_password_hash|check_password_hash|get_password_hash|make_password|set_password|hashSync|hashPassword|scryptSync|pbkdf2(?:_hmac|Sync)?|password_hash)\s*\(|\.hash\(\s*\w*password|passlib|pwdlib|CryptContext|crypto\.subtle|Hash::make|has_secure_password|PasswordHasher|PasswordHash\(|PasswordEncoder/i;
// Code, not markup: tutorial pages show hashing in sample code without running it.
const LOGIC = new Set(['JavaScript', 'TypeScript', 'Python', 'Go', 'Java', 'Kotlin', 'C#', 'PHP', 'Ruby', 'Rust', 'Swift', 'Dart', 'C/C++']);
// The password field set from a variable. JS: `password: pwd`, or a bare `password,` in an object.
// Python: `self.password = password`, `User(password=data['password'])`. (`password: str` in Python is a type.)
const STORE = {
  js: [/^\s*password\s*:\s*(?!['"`])[A-Za-z_$][\w.$]*\s*,?\s*(?:\/\/.*)?$/, /^\s*password\s*,?\s*(?:\/\/.*)?$/],
  py: [/\bself\.password\s*=\s*(?!['"])\w+(?:\[['"]password['"]\])?\s*$/, /\bpassword\s*=\s*(?:request_data|data|form|body|request\.\w+)\[['"]password['"]\]/],
};
const storePatterns = (lang) => (lang === 'Python' ? STORE.py : lang === 'JavaScript' || lang === 'TypeScript' ? STORE.js : []);
// The same file saves to a database or defines a model (not just any `.create(`, which HTTP clients have too).
const DATABASE = /\bdb\.(?:Model|Column|session|collection)|\bColumn\(|\bSchema\(|insertOne|insertMany|session\.add\(|\.collection\(\s*['"]|models\.Model|INSERT\s+INTO/i;
// Commented-out code ("Fix: use bcrypt here") does not hash anything.
const withoutComments = (content) => content.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)(?:\/\/|#).*$/gm, '$1');
const MAX_FINDINGS = 2;

/**
 * @param {{path:string, content:string}[]} files every file of the repository
 * @returns {object[]} at most two findings, where a password field is set for storage
 */
export function findPlaintextPasswords(files) {
  const own = files.filter((f) => LOGIC.has(languageOf(f.path)) && !VENDORED.test(f.path) && !MINIFIED.test(f.path) && !isNonProduction(f.path));
  if (own.some((f) => HASHING.test(withoutComments(f.content)))) return [];
  const out = [];
  for (const { path, content } of own) {
    const store = storePatterns(languageOf(path));
    if (!store.length || !DATABASE.test(withoutComments(content))) continue;
    const lines = content.split(/\r?\n/);
    const i = lines.findIndex((text) => store.some((re) => re.test(text)));
    if (i < 0) continue;
    out.push({
      ruleId: 'plaintext-password',
      category: 'security',
      severity: 'high',
      file: path,
      line: i + 1,
      snippet: lines[i].trim().slice(0, 300),
      message: 'Passwords are saved as typed: nothing in this repository hashes them. Anyone who reads the database, or a backup of it, has every password; hash them with bcrypt, scrypt or Argon2.',
    });
    if (out.length >= MAX_FINDINGS) break;
  }
  return out;
}
