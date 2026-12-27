import { NotFoundException } from '@nestjs/common';
import { Test, TestingModule } from '@nestjs/testing';
import { PrismaService } from '../prisma/prisma.service';
import { CompaniesService } from './companies.service';

describe('CompaniesService', () => {
  const companyDelegate = {
    create: jest.fn(),
    findMany: jest.fn(),
    findFirst: jest.fn(),
    update: jest.fn(),
    deleteMany: jest.fn(),
  };
  let service: CompaniesService;

  beforeEach(async () => {
    jest.clearAllMocks();

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        CompaniesService,
        {
          provide: PrismaService,
          useValue: { company: companyDelegate },
        },
      ],
    }).compile();

    service = module.get<CompaniesService>(CompaniesService);
  });

  it('creates a company for the specified user and normalizes optional fields', async () => {
    const company = { id: 'company-id', userId: 'user-id', name: 'Acme' };
    companyDelegate.create.mockResolvedValue(company);

    await expect(
      service.create('user-id', {
        name: ' Acme ',
        website: '  ',
        location: ' San Francisco ',
      }),
    ).resolves.toBe(company);

    expect(companyDelegate.create).toHaveBeenCalledWith({
      data: {
        name: 'Acme',
        website: null,
        location: 'San Francisco',
        industry: null,
        user: { connect: { id: 'user-id' } },
      },
    });
  });

  it('lists only companies owned by the specified user', async () => {
    companyDelegate.findMany.mockResolvedValue([]);

    await service.findAll('user-id');

    expect(companyDelegate.findMany).toHaveBeenCalledWith({
      where: { userId: 'user-id' },
      orderBy: { name: 'asc' },
    });
  });

  it('updates only a company owned by the specified user', async () => {
    const company = { id: 'company-id', userId: 'user-id', name: 'Updated' };
    companyDelegate.update.mockResolvedValue(company);

    await expect(
      service.update('user-id', 'company-id', { name: ' Updated ' }),
    ).resolves.toBe(company);

    expect(companyDelegate.update).toHaveBeenCalledWith({
      where: { id: 'company-id', userId: 'user-id' },
      data: { name: 'Updated' },
    });
  });

  it('returns not found when deleting a company owned by another user', async () => {
    companyDelegate.deleteMany.mockResolvedValue({ count: 0 });

    await expect(
      service.remove('other-user-id', 'company-id'),
    ).rejects.toBeInstanceOf(NotFoundException);

    expect(companyDelegate.deleteMany).toHaveBeenCalledWith({
      where: { id: 'company-id', userId: 'other-user-id' },
    });
  });
});
