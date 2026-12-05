// Trusted Types: the server sends require-trusted-types-for 'script'. The
// app writes no HTML from strings; the only script URL it creates is the
// same-origin crypto worker.
type Policy = { createScriptURL(s: string): unknown };

let policy: Policy | null | undefined;

export function scriptURL(url: string): unknown {
  const tt = (globalThis as { trustedTypes?: { createPolicy(n: string, r: object): Policy } }).trustedTypes;
  if (policy === undefined) {
    policy = tt
      ? tt.createPolicy('passlatch', {
          createScriptURL: (s: string) => {
            const u = new URL(s, location.href);
            if (u.origin !== location.origin) throw new TypeError('cross-origin script URL');
            return u.href;
          },
        })
      : null;
  }
  return policy ? policy.createScriptURL(url) : url;
}
