import { ApiProperty } from '@nestjs/swagger';
import { Transform } from 'class-transformer';
import {
  IsEmail,
  IsString,
  Matches,
  MaxLength,
  MinLength,
} from 'class-validator';
import {
  EMAIL_MAX_LENGTH,
  PASSWORD_POLICY,
  PASSWORD_POLICY_MESSAGE,
} from '../../common/auth-policy';

export function NormalizeEmail() {
  return Transform(({ value }: { value: unknown }) =>
    typeof value === 'string' ? value.trim().toLowerCase() : value,
  );
}

export class EmailField {
  @ApiProperty({ example: 'user@example.com' })
  @NormalizeEmail()
  @IsEmail()
  @MaxLength(EMAIL_MAX_LENGTH)
  email!: string;
}

export class EmailPasswordFields extends EmailField {
  @ApiProperty({ example: 'Str0ng!Passphrase' })
  @IsString()
  @Matches(PASSWORD_POLICY, { message: PASSWORD_POLICY_MESSAGE })
  password!: string;
}

export class LoginFields extends EmailField {
  @ApiProperty({ example: 'Str0ng!Passphrase' })
  @IsString()
  @MinLength(1)
  password!: string;
}

export class EmailOtpFields extends EmailField {
  @ApiProperty({ example: '123456', pattern: '^\\d{6}$' })
  @IsString()
  @Matches(/^\d{6}$/, { message: 'otp must be a 6-digit code' })
  otp!: string;
}

export class ResetPasswordFields {
  @ApiProperty({ description: 'Single-use password reset grant' })
  @IsString()
  @MinLength(32)
  @MaxLength(512)
  resetGrant!: string;

  @ApiProperty({ example: 'N3w!StrongPassphrase' })
  @IsString()
  @Matches(PASSWORD_POLICY, { message: PASSWORD_POLICY_MESSAGE })
  newPassword!: string;
}

export class ChangePasswordFields {
  @ApiProperty({ example: 'Str0ng!Passphrase' })
  @IsString()
  @MinLength(1)
  currentPassword!: string;

  @ApiProperty({ example: 'N3w!StrongPassphrase' })
  @IsString()
  @Matches(PASSWORD_POLICY, { message: PASSWORD_POLICY_MESSAGE })
  newPassword!: string;
}

export class LinkPasswordFields {
  @ApiProperty({ example: '123456', pattern: '^\\d{6}$' })
  @IsString()
  @Matches(/^\d{6}$/, { message: 'otp must be a 6-digit code' })
  otp!: string;

  @ApiProperty({ example: 'Str0ng!Passphrase' })
  @IsString()
  @Matches(PASSWORD_POLICY, { message: PASSWORD_POLICY_MESSAGE })
  password!: string;
}
