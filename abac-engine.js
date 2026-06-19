const { ipInCidr } = require('./context-service');

const TIME_RANGE_RE = /^(\d{2}):(\d{2})-(\d{2}):(\d{2})$/;

function hhmmToMinutes(hhmm) {
  const [h, m] = hhmm.split(':').map(Number);
  return h * 60 + m;
}

function isInTimeRange(hhmm, rangeStr) {
  const m = rangeStr.match(TIME_RANGE_RE);
  if (!m) return false;
  const currentMin = hhmmToMinutes(hhmm);
  const startMin = parseInt(m[1]) * 60 + parseInt(m[2]);
  const endMin = parseInt(m[3]) * 60 + parseInt(m[4]);

  if (startMin <= endMin) {
    return currentMin >= startMin && currentMin <= endMin;
  }
  return currentMin >= startMin || currentMin <= endMin;
}

function getContextValue(context, attr) {
  if (attr === 'geolocation') return context.geolocation?.region;
  if (attr === 'country') return context.geolocation?.country;
  if (attr === 'city') return context.geolocation?.city;
  if (attr === 'time' || attr === 'hhmm') return context.time?.hhmm;
  if (attr === 'hour24') return context.time?.hour24;
  if (attr === 'minute') return context.time?.minute;
  if (attr === 'weekday') return context.time?.weekday;
  if (attr === 'dayOfWeek') return context.time?.dayOfWeek;
  if (attr === 'client_ip') return context.client?.ip;
  if (attr === 'browser') return context.device?.browser;
  if (attr === 'is_mobile') return context.device?.isMobile;
  if (attr === 'is_bot') return context.device?.isBot;
  if (attr === 'risk_level') return context.risk?.level;

  const parts = attr.split('.');
  let current = context;
  for (const p of parts) {
    if (current && typeof current === 'object' && p in current) {
      current = current[p];
    } else {
      return undefined;
    }
  }
  return current;
}

function deepEqual(a, b) {
  if (a === b) return true;
  if (typeof a !== typeof b) return false;
  if (a === null || b === null) return a === b;
  if (typeof a !== 'object') return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) {
    if (a.length !== b.length) return false;
    return a.every((item, i) => deepEqual(item, b[i]));
  }
  const keysA = Object.keys(a);
  const keysB = Object.keys(b);
  if (keysA.length !== keysB.length) return false;
  return keysA.every(k => deepEqual(a[k], b[k]));
}

function evalOperator(attrValue, operator, operand, context) {
  switch (operator) {
    case '$eq':
      return deepEqual(attrValue, operand);
    case '$ne':
      return !deepEqual(attrValue, operand);
    case '$in':
      return Array.isArray(operand) && operand.some(v => deepEqual(attrValue, v));
    case '$nin':
      return Array.isArray(operand) && !operand.some(v => deepEqual(attrValue, v));
    case '$gt':
      return typeof attrValue === 'number' && typeof operand === 'number' && attrValue > operand;
    case '$gte':
      return typeof attrValue === 'number' && typeof operand === 'number' && attrValue >= operand;
    case '$lt':
      return typeof attrValue === 'number' && typeof operand === 'number' && attrValue < operand;
    case '$lte':
      return typeof attrValue === 'number' && typeof operand === 'number' && attrValue <= operand;
    case '$cidr':
      return typeof attrValue === 'string' && typeof operand === 'string' && ipInCidr(attrValue, operand);
    case '$regex':
      if (typeof attrValue !== 'string') return false;
      try {
        const re = operand instanceof RegExp ? operand : new RegExp(operand);
        return re.test(attrValue);
      } catch { return false; }
    case '$timeRange':
      if (typeof attrValue !== 'string') return false;
      return isInTimeRange(attrValue, operand);
    default:
      return false;
  }
}

function isOperatorObject(obj) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
  return Object.keys(obj).every(k => k.startsWith('$'));
}

function evalAttributeCondition(attr, condition, context, trace) {
  const value = getContextValue(context, attr);

  if (attr === 'time' && typeof condition === 'string' && TIME_RANGE_RE.test(condition)) {
    const result = isInTimeRange(context.time?.hhmm || '00:00', condition);
    trace.push({ attr, type: 'timeRange', expected: condition, actual: context.time?.hhmm, result });
    return result;
  }

  if (isOperatorObject(condition)) {
    const checks = [];
    for (const [op, operand] of Object.entries(condition)) {
      if (op === '$not') {
        const inner = evalAttributeCondition(attr, operand, context, trace);
        checks.push(!inner);
        trace.push({ attr, op: '$not', result: !inner });
      } else {
        const r = evalOperator(value, op, operand, context);
        checks.push(r);
        trace.push({ attr, op, expected: operand, actual: value, result: r });
      }
    }
    return checks.every(Boolean);
  }

  if (Array.isArray(condition)) {
    const result = condition.some(v => deepEqual(value, v));
    trace.push({ attr, type: 'inList', expected: condition, actual: value, result });
    return result;
  }

  const result = deepEqual(value, condition);
  trace.push({ attr, type: 'eq', expected: condition, actual: value, result });
  return result;
}

function evalCondition(condition, context, trace = []) {
  if (!condition || typeof condition !== 'object' || Array.isArray(condition)) {
    trace.push({ error: 'invalid condition', value: condition, result: false });
    return false;
  }

  const keys = Object.keys(condition);

  if (keys.includes('$and')) {
    if (!Array.isArray(condition.$and)) {
      trace.push({ op: '$and', error: 'operand must be array', result: false });
      return false;
    }
    const results = condition.$and.map((sub, i) => {
      const subTrace = [];
      const r = evalCondition(sub, context, subTrace);
      trace.push({ op: '$and', index: i, result: r, children: subTrace });
      return r;
    });
    return results.every(Boolean);
  }

  if (keys.includes('$or')) {
    if (!Array.isArray(condition.$or)) {
      trace.push({ op: '$or', error: 'operand must be array', result: false });
      return false;
    }
    const results = condition.$or.map((sub, i) => {
      const subTrace = [];
      const r = evalCondition(sub, context, subTrace);
      trace.push({ op: '$or', index: i, result: r, children: subTrace });
      return r;
    });
    return results.some(Boolean);
  }

  if (keys.includes('$not')) {
    if (typeof condition.$not !== 'object' || Array.isArray(condition.$not)) {
      trace.push({ op: '$not', error: 'operand must be object', result: false });
      return false;
    }
    const subTrace = [];
    const inner = evalCondition(condition.$not, context, subTrace);
    trace.push({ op: '$not', result: !inner, children: subTrace });
    return !inner;
  }

  const results = [];
  for (const key of keys) {
    if (key.startsWith('$')) {
      trace.push({ error: `unsupported top-level operator: ${key}`, result: false });
      results.push(false);
      continue;
    }
    results.push(evalAttributeCondition(key, condition[key], context, trace));
  }
  return results.every(Boolean);
}

class ABACEngine {
  constructor() {
    this.evalCount = 0;
    this.passCount = 0;
    this.failCount = 0;
  }

  evaluate(condition, context) {
    this.evalCount++;
    const trace = [];
    const start = process.hrtime.bigint();

    try {
      const result = evalCondition(condition, context, trace);
      const elapsedNs = Number(process.hrtime.bigint() - start);

      if (result) this.passCount++;
      else this.failCount++;

      return {
        pass: result,
        trace,
        elapsedMicros: Math.round(elapsedNs / 1000),
      };
    } catch (err) {
      this.failCount++;
      return {
        pass: false,
        trace: [{ error: err.message, result: false }],
        elapsedMicros: 0,
      };
    }
  }

  validateCondition(condition) {
    const errors = [];
    if (!condition || typeof condition !== 'object' || Array.isArray(condition)) {
      errors.push('condition must be a non-null object');
      return { valid: false, errors };
    }
    this._validateNode(condition, errors, []);
    return { valid: errors.length === 0, errors };
  }

  _validateNode(node, errors, path) {
    const keys = Object.keys(node);
    for (const key of keys) {
      const currentPath = [...path, key];

      if (key === '$and' || key === '$or') {
        if (!Array.isArray(node[key])) {
          errors.push(`${currentPath.join('.')}: must be an array`);
          continue;
        }
        node[key].forEach((child, i) => {
          if (!child || typeof child !== 'object' || Array.isArray(child)) {
            errors.push(`${currentPath.join('.')}[${i}]: must be a condition object`);
          } else {
            this._validateNode(child, errors, [...currentPath, String(i)]);
          }
        });
        continue;
      }

      if (key === '$not') {
        if (!node[key] || typeof node[key] !== 'object' || Array.isArray(node[key])) {
          errors.push(`${currentPath.join('.')}: must be a condition object`);
        } else {
          this._validateNode(node[key], errors, currentPath);
        }
        continue;
      }

      if (key.startsWith('$')) {
        errors.push(`${currentPath.join('.')}: unknown operator ${key}`);
        continue;
      }

      const value = node[key];
      if (value && typeof value === 'object' && !Array.isArray(value)) {
        const innerKeys = Object.keys(value);
        for (const ik of innerKeys) {
          if (!['$eq', '$ne', '$in', '$nin', '$gt', '$gte', '$lt', '$lte', '$cidr', '$regex', '$timeRange', '$not'].includes(ik)) {
            errors.push(`${currentPath.join('.')}.${ik}: unknown comparison operator`);
          }
        }
      }
    }
  }

  getStats() {
    return {
      evalCount: this.evalCount,
      passCount: this.passCount,
      failCount: this.failCount,
      passRate: this.evalCount > 0 ? `${(this.passCount / this.evalCount * 100).toFixed(1)}%` : '0%',
    };
  }
}

module.exports = {
  ABACEngine,
  isInTimeRange,
  hhmmToMinutes,
  evalCondition,
  getContextValue,
};
