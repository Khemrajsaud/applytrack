
import { ValidationPipe } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import {
  DocumentBuilder,
  SwaggerModule,
} from '@nestjs/swagger';
import cookieParser from 'cookie-parser';
import { AppModule } from './app.module';

async function bootstrap() {
  const app = await NestFactory.create(AppModule);

  const frontendUrl =
    process.env.FRONTEND_URL ?? 'http://localhost:3000';

  const port = Number(process.env.PORT ?? 5000);

 
  app.setGlobalPrefix('api/v1');


  const trustProxy = process.env.TRUST_PROXY;

  if (trustProxy) {
    app.getHttpAdapter()
      .getInstance()
      .set('trust proxy', trustProxy);
  }


  app.use(cookieParser());


  app.enableCors({
    origin: frontendUrl,
    credentials: true,
    methods: [
      'GET',
      'POST',
      'PATCH',
      'PUT',
      'DELETE',
      'OPTIONS',
    ],
    allowedHeaders: [
      'Content-Type',
      'Accept',
      'Authorization',
      'X-CSRF-Token',
      'X-Clerk-Token',
    ],
  });

 
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      transform: true,
    }),
  );

  const swaggerConfig = new DocumentBuilder()
    .setTitle('ApplyTrack API')
    .setDescription(
      'ApplyTrack backend API documentation',
    )
    .setVersion('1.0')
    .addBearerAuth(
      {
        type: 'http',
        scheme: 'bearer',
        bearerFormat: 'JWT',
      },
      'jwt',
    )
    .build();

  const document = SwaggerModule.createDocument(
    app,
    swaggerConfig,
  );

  SwaggerModule.setup('docs', app, document, {
    useGlobalPrefix: true,
    swaggerOptions: {
      persistAuthorization: true,
    },
  });

  await app.listen(port);

  console.log(
    `Application running: http://localhost:${port}/api/v1`,
  );

  console.log(
    `Swagger documentation: http://localhost:${port}/api/v1/docs`,
  );
}

void bootstrap();
