import { escapeHtml, renderEmailLayout, type EmailTemplate } from './template-utils';

export function passwordChangedTemplate(params: {
  name: string;
  reason: 'reset' | 'change' | 'link';
}): EmailTemplate {
  const subject = 'Your ApplyTrack password was changed';
  const description =
    params.reason === 'reset'
      ? 'Your password was successfully reset.'
      : params.reason === 'link'
        ? 'A password was added to your ApplyTrack account.'
        : 'Your password was successfully changed.';

  const bodyHtml = `
    <p>Hi ${escapeHtml(params.name)},</p>
    <p>${description}</p>
    <p>If this was not you, please contact support immediately and reset your password.</p>`;

  return {
    subject,
    html: renderEmailLayout(subject, bodyHtml),
    text: `Hi ${params.name},\n\n${description}\nIf this was not you, please contact support immediately and reset your password.`,
  };
}
