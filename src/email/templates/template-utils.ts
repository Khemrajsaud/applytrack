export interface EmailTemplate {
  subject: string;
  html: string;
  text: string;
}

export function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function renderEmailLayout(title: string, bodyHtml: string): string {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <title>${escapeHtml(title)}</title>
  </head>
  <body style="margin:0;padding:24px;background:#f8fafc;font-family:Arial,sans-serif;color:#0f172a;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:12px;padding:32px;">
      <tr><td style="font-size:18px;font-weight:700;color:#1d4ed8;">ApplyTrack</td></tr>
      <tr><td style="padding-top:20px;font-size:15px;line-height:1.6;">${bodyHtml}</td></tr>
      <tr><td style="padding-top:24px;font-size:12px;color:#64748b;">If you did not request this, you can safely ignore this email.</td></tr>
    </table>
  </body>
</html>`;
}
