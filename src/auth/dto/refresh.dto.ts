import { ApiPropertyOptional } from '@nestjs/swagger';
import { IsOptional, IsString } from 'class-validator';

export class RefreshDto {
  @ApiPropertyOptional({ description: 'Refresh token when not using the HttpOnly cookie' })
  @IsOptional()
  @IsString()
  refreshToken?: string;
}
