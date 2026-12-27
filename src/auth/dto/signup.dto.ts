import { ApiProperty } from '@nestjs/swagger';
import { IsString, Matches, MaxLength, MinLength } from 'class-validator';
import { EmailPasswordFields } from './fields';

export class SignupDto extends EmailPasswordFields {
  @ApiProperty({ example: 'Jane Doe', maxLength: 100 })
  @IsString()
  @MinLength(1)
  @MaxLength(100)
  @Matches(/\S/, { message: 'name must contain a non-whitespace character' })
  name!: string;
}
