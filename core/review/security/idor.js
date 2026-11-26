// IDOR ("insecure direct object reference"): a handler loads, changes or deletes a record by an
// id the user sent, and never checks the record belongs to them. Only checked in apps that have
// logged-in users at all; a public API has no "other users" to protect.
import { walk, isFunction, methodName, keyName, textOf } from '../ast.js';
import { taintOf } from './requests.js';

const BY_ID = new Set(['findById', 'findByIdAndUpdate', 'findByIdAndDelete', 'findByIdAndRemove', 'findByPk']);
const BY_FILTER = new Set(['findOne', 'find', 'findOneAndUpdate', 'findOneAndDelete', 'updateOne', 'deleteOne', 'update', 'destroy', 'findUnique', 'delete']);
const ID_KEY = new Set(['id', '_id']);
const HAS_USERS = /\breq\.(?:user|session|isAuthenticated)|res\.locals\.user|ctx\.state\.user|passport/;
// Signs the handler ties the record to the logged-in user.
const OWNERSHIP = /\breq\.(?:user|session|auth)|res\.locals\.user|ctx\.state\.user|owner|userId|user_id|createdBy|author|accountId|tenant/i;

/** The request part an id lookup uses, or null. */
function idFromRequest(call, vars) {
  const method = methodName(call);
  const arg = call.arguments[0];
  if (BY_ID.has(method)) return taintOf(arg, vars);
  if (!BY_FILTER.has(method) || arg?.type !== 'ObjectExpression') return null;
  const whereProp = arg.properties.find((p) => p.type === 'Property' && keyName(p.key, p.computed) === 'where');
  const filter = whereProp?.value?.type === 'ObjectExpression' ? whereProp.value : arg;
  const props = filter.properties.filter((p) => p.type === 'Property');
  if (props.some((p) => OWNERSHIP.test(keyName(p.key, p.computed) ?? ''))) return null;
  const idProp = props.find((p) => ID_KEY.has(keyName(p.key, p.computed)));
  return idProp ? taintOf(idProp.value, vars) : null;
}

export function findIdor(file, parsed, lines, { vars }) {
  if (!HAS_USERS.test(parsed.code)) return [];
  const out = [];
  walk(parsed.ast, (node, ancestors) => {
    if (node.type !== 'CallExpression') return;
    const part = idFromRequest(node, vars);
    if (!part) return;
    const handler = ancestors.findLast(isFunction);
    if (handler && OWNERSHIP.test(textOf(parsed.code, handler))) return;
    const line = node.loc?.start.line ?? 1;
    out.push({
      ruleId: 'idor-suspect',
      category: 'security',
      severity: 'medium',
      file,
      line,
      message: `Looks up a record by an id from req.${part} without checking it belongs to the logged-in user, so users may reach each other's data.`,
      snippet: (lines[line - 1] ?? '').trim().slice(0, 300),
    });
  });
  return out;
}
