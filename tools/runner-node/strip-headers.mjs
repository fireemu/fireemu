/// Removes internal headers from `req.headers`, `req.rawHeaders`, and `req.headersDistinct`
/// without eagerly invoking Node's prototype `headersDistinct` getter (which on Node <= 24.14.0
/// throws TypeError on headers named `constructor`, `__proto__`, etc. and reads stale `kHeadersCount`
/// after `rawHeaders` is shortened).

function buildHeadersDistinct(rawHeaders) {
  const distinct = Object.create(null);
  if (Array.isArray(rawHeaders)) {
    for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
      const key = String(rawHeaders[i]).toLowerCase();
      const val = String(rawHeaders[i + 1]);
      if (distinct[key] === undefined) distinct[key] = [val];
      else distinct[key].push(val);
    }
  }
  return distinct;
}

export function syncHeadersDistinctAfterStrip(req, lowerNames) {
  if (!req || typeof req !== "object") return;
  if (Object.prototype.hasOwnProperty.call(req, "headersDistinct")) {
    const desc = Object.getOwnPropertyDescriptor(req, "headersDistinct");
    if (desc && "value" in desc && desc.value && typeof desc.value === "object") {
      for (const name of lowerNames) {
        delete desc.value[name];
      }
    }
    return;
  }
  if (!Array.isArray(req.rawHeaders)) return;
  Object.defineProperty(req, "headersDistinct", {
    configurable: true,
    enumerable: true,
    get() {
      const distinct = buildHeadersDistinct(this.rawHeaders);
      Object.defineProperty(this, "headersDistinct", {
        value: distinct,
        configurable: true,
        enumerable: true,
        writable: true,
      });
      return distinct;
    },
    set(value) {
      Object.defineProperty(this, "headersDistinct", {
        value,
        configurable: true,
        enumerable: true,
        writable: true,
      });
    },
  });
}

export function stripRequestHeaders(req, lowerNames) {
  const names = Array.isArray(lowerNames) ? lowerNames : [lowerNames];
  if (req.headers && typeof req.headers === "object") {
    for (const key of Object.keys(req.headers)) {
      if (names.includes(key.toLowerCase())) delete req.headers[key];
    }
  }
  if (Array.isArray(req.rawHeaders)) {
    const kept = [];
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      if (!names.includes(String(req.rawHeaders[i]).toLowerCase())) {
        kept.push(req.rawHeaders[i], req.rawHeaders[i + 1]);
      }
    }
    req.rawHeaders = kept;
  }
  syncHeadersDistinctAfterStrip(req, names);
}
