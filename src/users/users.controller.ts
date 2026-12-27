import { Controller, Get, NotFoundException, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiOperation, ApiTags } from '@nestjs/swagger';
import { CurrentUser } from '../auth/decorators/current-user.decorator';
import { UnifiedAuthGuard } from '../auth/guards/unified-auth.guard';
import type { AuthenticatedUser } from '../auth/interfaces/authenticated-request.interface';
import { UsersService } from './users.service';

@ApiTags('users')
@ApiBearerAuth('jwt')
@UseGuards(UnifiedAuthGuard)
@Controller('users')
export class UsersController {
  constructor(private readonly usersService: UsersService) {}

  @Get('me')
  @ApiOperation({ summary: 'Get the current internal application user profile' })
  async getMe(@CurrentUser() user: AuthenticatedUser) {
    const profile = await this.usersService.findSafeById(user.userId);
    if (!profile) {
      throw new NotFoundException('User not found');
    }
    return profile;
  }
}
