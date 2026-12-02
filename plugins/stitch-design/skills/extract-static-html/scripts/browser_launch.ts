/**
 * Launch the headless browser with its sandbox on.
 *
 * The page being captured is untrusted, and the sandbox is what contains a
 * renderer exploit. It is turned off only when the launch itself fails for a
 * sandbox reason (root in a container, no user namespaces), and that is logged.
 */
export function isSandboxLaunchError(err: unknown): boolean {
  const message = (err as { message?: string } | null)?.message ?? '';
  return /no-sandbox|sandbox|zygote|namespace|running as root/i.test(message);
}

export async function launchBrowser<T>(
  launch: (args: string[]) => Promise<T>,
  extraArgs: string[] = [],
): Promise<T> {
  const base = ['--disable-dev-shm-usage', ...extraArgs];
  try {
    return await launch(base);
  } catch (err) {
    if (!isSandboxLaunchError(err)) throw err;
    console.warn('⚠️  Browser sandbox unavailable here; retrying without it. Only capture pages you trust.');
    return launch(['--no-sandbox', '--disable-setuid-sandbox', ...base]);
  }
}
