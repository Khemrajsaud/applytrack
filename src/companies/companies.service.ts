import { Injectable, NotFoundException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { CreateCompanyDto } from './dto/create-company.dto';
import { UpdateCompanyDto } from './dto/update-company.dto';

@Injectable()
export class CompaniesService {
  constructor(private readonly prisma: PrismaService) {}

  create(userId: string, dto: CreateCompanyDto) {
    return this.prisma.company.create({
      data: {
        name: dto.name.trim(),
        website: dto.website?.trim() || null,
        location: dto.location?.trim() || null,
        industry: dto.industry?.trim() || null,
        user: { connect: { id: userId } },
      },
    });
  }

  findAll(userId: string) {
    return this.prisma.company.findMany({
      where: { userId },
      orderBy: { name: 'asc' },
    });
  }

  async findOne(userId: string, companyId: string) {
    const company = await this.prisma.company.findFirst({
      where: { id: companyId, userId },
    });

    if (!company) {
      throw new NotFoundException('Company not found');
    }

    return company;
  }

  async update(userId: string, companyId: string, dto: UpdateCompanyDto) {
    const data: Prisma.CompanyUpdateInput = {};

    if (dto.name !== undefined) {
      data.name = dto.name.trim();
    }
    if (dto.website !== undefined) {
      data.website = dto.website.trim() || null;
    }
    if (dto.location !== undefined) {
      data.location = dto.location.trim() || null;
    }
    if (dto.industry !== undefined) {
      data.industry = dto.industry.trim() || null;
    }

    try {
      return await this.prisma.company.update({
        where: { id: companyId, userId },
        data,
      });
    } catch (error) {
      if (
        error instanceof Prisma.PrismaClientKnownRequestError &&
        error.code === 'P2025'
      ) {
        throw new NotFoundException('Company not found');
      }

      throw error;
    }
  }

  async remove(userId: string, companyId: string): Promise<void> {
    const result = await this.prisma.company.deleteMany({
      where: { id: companyId, userId },
    });

    if (result.count === 0) {
      throw new NotFoundException('Company not found');
    }
  }
}
