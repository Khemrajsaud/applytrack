import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Patch,
  Post,
  UseGuards,
} from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiNoContentResponse,
  ApiOperation,
  ApiTags,
} from '@nestjs/swagger';
import { CurrentUser } from '../auth/decorators/current-user.decorator';
import { UnifiedAuthGuard } from '../auth/guards/unified-auth.guard';
import type { AuthenticatedUser } from '../auth/interfaces/authenticated-request.interface';
import { CompaniesService } from './companies.service';
import { CreateCompanyDto } from './dto/create-company.dto';
import { UpdateCompanyDto } from './dto/update-company.dto';

@ApiTags('companies')
@ApiBearerAuth('jwt')
@UseGuards(UnifiedAuthGuard)
@Controller('companies')
export class CompaniesController {
  constructor(private readonly companiesService: CompaniesService) {}

  private getLocalUserId(user: AuthenticatedUser): string {
    return user.userId;
  }

  @Post()
  @ApiOperation({ summary: 'Create a company for the current user' })
  async create(
    @CurrentUser() user: AuthenticatedUser,
    @Body() dto: CreateCompanyDto,
  ) {
    const userId = this.getLocalUserId(user);
    return this.companiesService.create(userId, dto);
  }

  @Get()
  @ApiOperation({ summary: 'List companies for the current user' })
  async findAll(@CurrentUser() user: AuthenticatedUser) {
    const userId = this.getLocalUserId(user);
    return this.companiesService.findAll(userId);
  }

  @Get(':id')
  @ApiOperation({ summary: 'Get a company owned by the current user' })
  async findOne(
    @CurrentUser() user: AuthenticatedUser,
    @Param('id', ParseUUIDPipe) companyId: string,
  ) {
    const userId = this.getLocalUserId(user);
    return this.companiesService.findOne(userId, companyId);
  }

  @Patch(':id')
  @ApiOperation({ summary: 'Update a company owned by the current user' })
  async update(
    @CurrentUser() user: AuthenticatedUser,
    @Param('id', ParseUUIDPipe) companyId: string,
    @Body() dto: UpdateCompanyDto,
  ) {
    const userId = this.getLocalUserId(user);
    return this.companiesService.update(userId, companyId, dto);
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiNoContentResponse({ description: 'Company deleted' })
  @ApiOperation({ summary: 'Delete a company owned by the current user' })
  async remove(
    @CurrentUser() user: AuthenticatedUser,
    @Param('id', ParseUUIDPipe) companyId: string,
  ) {
    const userId = this.getLocalUserId(user);
    return this.companiesService.remove(userId, companyId);
  }
}
