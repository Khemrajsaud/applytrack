export function getClientIp(request: Record<string, unknown>): string {
  if (typeof request.ip === 'string') {
    return request.ip;
  }
  const socket = request.socket as { remoteAddress?: string } | undefined;
  return socket?.remoteAddress ?? 'unknown';
}

/** Combines IP and normalized email so abuse is bounded per source and per account. */
export function ipEmailTracker(request: Record<string, unknown>): string {
  const body = request.body as { email?: unknown } | undefined;
  const email =
    typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
  return `${getClientIp(request)}:${email}`;
}

export function ipTracker(request: Record<string, unknown>): string {
  return getClientIp(request);
}
