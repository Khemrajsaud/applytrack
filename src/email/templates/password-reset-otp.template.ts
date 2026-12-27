import { escapeHtml, renderEmailLayout, type EmailTemplate } from './template-utils';

export function passwordResetOtpTemplate(params: {
  name: string;
  otp: string;
  expiresInMinutes: number;
}): EmailTemplate {
  const subject = 'Reset your ApplyTrack password';
  const bodyHtml = `
    <p>Hi ${escapeHtml(params.name)},</p>
    <p>Use the code below to reset your ApplyTrack password:</p>
    <p style="font-size:30px;font-weight:700;letter-spacing:8px;text-align:center;margin:24px 0;">${escapeHtml(params.otp)}</p>
    <p>This code expires in ${params.expiresInMinutes} minutes and can only be used once.</p>
    <p>If you did not request a password reset, consider changing your password.</p>`;

  return {
    subject,
    html: renderEmailLayout(subject, bodyHtml),
    text: `Hi ${params.name},\n\nUse this code to reset your ApplyTrack password: ${params.otp}\nIt expires in ${params.expiresInMinutes} minutes and can only be used once.`,
  };
}
