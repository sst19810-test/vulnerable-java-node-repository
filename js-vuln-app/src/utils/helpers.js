// CWE-1321: Prototype Pollution
// CWE-400: ReDoS (Regular Expression Denial of Service)
// CWE-94: Code injection via eval

// CWE-1321: Unsafe merge — user input can pollute Object.prototype
function mergeDeep(target, source) {
  for (const key of Object.keys(source)) {
    // No check for __proto__, constructor, prototype
    if (typeof source[key] === 'object') {
      if (!target[key]) target[key] = {};
      mergeDeep(target[key], source[key]); // SINK: prototype pollution (CWE-1321)
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

// CWE-1321: Another prototype pollution vector via bracket notation
function setNestedValue(obj, path, value) {
  const parts = path.split('.'); // SOURCE: user-controlled path
  let current = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    current = current[parts[i]]; // SINK: prototype pollution
  }
  current[parts[parts.length - 1]] = value;
}

// CWE-400: ReDoS — catastrophic backtracking regex applied to user input
function validateEmail(email) {
  // Vulnerable regex with nested quantifiers
  const emailRegex = /^([a-zA-Z0-9]+)*@[a-zA-Z0-9]+\.[a-zA-Z]+$/; // SINK: ReDoS
  return emailRegex.test(email); // user input tested against backtracking regex
}

// CWE-94: eval() on user-supplied expression
function calculateExpression(expr) {
  return eval(expr); // SINK: code injection (CWE-94)
}

// CWE-94: new Function() equivalent to eval
function runTemplate(template, data) {
  const fn = new Function('data', `return \`${template}\``); // SINK: CWE-94
  return fn(data);
}

module.exports = { mergeDeep, setNestedValue, validateEmail, calculateExpression, runTemplate };
