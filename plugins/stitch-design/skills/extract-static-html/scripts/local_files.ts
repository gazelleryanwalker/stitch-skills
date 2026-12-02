/**
 * Resolve local asset references for inlining, confined to one root directory.
 *
 * HTML handed to post_process.ts can come from an untrusted page, so a
 * reference such as src="/etc/passwd" or src="../../.ssh/id_rsa" must never be
 * read and embedded in the output. Only image files that really live inside
 * the root (after following symlinks) are returned.
 */
import fs from 'node:fs';
import path from 'node:path';

export const IMAGE_EXTENSIONS = new Set([
  '.svg', '.png', '.jpg', '.jpeg', '.gif', '.webp', '.avif', '.bmp', '.ico',
  '.tiff', '.tif', '.apng', '.cur',
]);

/**
 * Returns the real path of `localPath` inside `rootDir`, or null when it is
 * missing, not an image, not a regular file, or outside the root.
 * A leading "/" means "from the root", as it does for a site-relative URL.
 */
export function resolveLocalFile(localPath: string, rootDir: string): string | null {
  if (!localPath || !rootDir || localPath.includes('\0')) return null;

  // Drop a query string or fragment: "img/logo.png?v=2" names "img/logo.png".
  const clean = localPath.split(/[?#]/, 1)[0];
  if (!IMAGE_EXTENSIONS.has(path.extname(clean).toLowerCase())) return null;

  try {
    const root = fs.realpathSync(rootDir);
    const real = fs.realpathSync(path.resolve(root, clean.replace(/^[/\\]+/, '')));
    if (!real.startsWith(root + path.sep)) return null;
    // The extension is checked again on the real file: a symlink named
    // "a.png" must not expose a target that is not an image.
    if (!IMAGE_EXTENSIONS.has(path.extname(real).toLowerCase())) return null;
    return fs.statSync(real).isFile() ? real : null;
  } catch {
    // Missing file, permission error, broken symlink.
    return null;
  }
}
