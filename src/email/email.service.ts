import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Resend } from 'resend';
import type { EmailTemplate } from './templates';

@Injectable()
export class EmailService {
  private readonly logger = new Logger(EmailService.name);
  private readonly resend: Resend | null = null;
  private readonly from: string | null = null;
  private readonly replyTo: string | undefined;

  constructor(private readonly configService: ConfigService) {
    const apiKey = configService.get<string>('RESEND_API_KEY')?.trim();
    const from = configService.get<string>('EMAIL_FROM')?.trim();
    this.replyTo = configService.get<string>('EMAIL_REPLY_TO')?.trim() || undefined;

    if (apiKey && from) {
      this.resend = new Resend(apiKey);
      this.from = from;
      return;
    }

    if (configService.get<string>('NODE_ENV') === 'production') {
      throw new Error('RESEND_API_KEY and EMAIL_FROM must be configured in production');
    }

    this.logger.warn(
      'Email delivery is disabled because RESEND_API_KEY or EMAIL_FROM is not configured',
    );
  }

  /**
   * Returns false on provider/config failure. Provider errors are logged generically
   * and never propagated to clients; callers invalidate one-time codes on failure.
   */
  async send(to: string, template: EmailTemplate): Promise<boolean> {
    if (!this.resend || !this.from) {
      return false;
    }

    try {
      const result = await this.resend.emails.send({
        from: this.from,
        replyTo: this.replyTo,
        to,
        subject: template.subject,
        html: template.html,
        text: template.text,
      });

      if (result.error) {
        this.logger.error(`Email provider rejected a message (${result.error.name ?? 'unknown'})`);
        return false;
      }

      return true;
    } catch (error) {
      this.logger.error(
        `Email delivery failed (${error instanceof Error ? error.name : 'unknown error'})`,
      );
      return false;
    }
  }
}
