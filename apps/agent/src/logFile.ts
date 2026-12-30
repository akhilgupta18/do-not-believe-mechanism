import { copyFileSync, fstatSync, ftruncateSync, statSync } from 'node:fs';

/** Where the launchd daemon writes (packaging/com.donotbelieve.agent.plist). Only root can write to this folder. */
export const MAC_LOG = '/var/log/dnb-agent.log';

/**
 * launchd never shortens the file it sends a daemon's output to, and macOS's own rotation would only rename it while we go
 * on writing to it. So the daemon does it: at the limit the file is kept as `<path>.1` (one copy) and starts empty.
 * Does nothing unless our output (`fd`) really is that file. Never throws: the log must not stop a check-in.
 */
export function keepLogSmall(path = MAC_LOG, max = 5 * 1024 * 1024, fd = 1): boolean {
  try {
    const out = fstatSync(fd);
    if (!out.isFile() || out.size < max) return false;
    const file = statSync(path);
    if (file.ino !== out.ino || file.dev !== out.dev) return false;
    copyFileSync(path, `${path}.1`);
    ftruncateSync(fd, 0);
    return true;
  } catch {
    return false;
  }
}
