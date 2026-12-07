import { readFileSync } from 'node:fs';

interface Pkg {
  version?: string;
  repository?: string | { url?: string };
}

function readPkg(): Pkg {
  try {
    return JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as Pkg;
  } catch {
    return {};
  }
}

const pkg = readPkg();

export const VERSION = pkg.version ?? '0.0.0';

/** Where the source lives, so the UI can link a build to its commit. Only a plain https GitHub repository counts. */
export const SOURCE_URL = ((): string | null => {
  const raw = typeof pkg.repository === 'string' ? pkg.repository : pkg.repository?.url;
  const m = /^(?:git\+)?(https:\/\/github\.com\/[\w.-]+\/[\w.-]+?)(?:\.git)?\/?$/.exec(raw ?? '');
  return m ? m[1]! : null;
})();
