# Enterprise IAM Authentication Service

## Overview

Enterprise IAM (Identity and Access Management) Authentication Service built using Spring Boot 3 and Java 21.

This project demonstrates how modern organizations manage user authentication, authorization, role management, account lifecycle, and audit logging through a centralized IAM platform.

The system follows enterprise architecture principles and is designed to simulate real-world authentication and access management scenarios commonly found in banking, financial services, and large-scale enterprise environments.

---

## Key Features

### Authentication

* User Registration
* User Login
* JWT Authentication
* Refresh Token
* Password Encryption (BCrypt)
* Logout

### Authorization

* Role-Based Access Control (RBAC)
* User Role Management
* Permission Management
* Protected API Endpoints

### User Management

* Create User
* Update User
* Disable Account
* Enable Account
* Reset Password
* User Profile

### Security

* Spring Security
* JWT Filter
* Stateless Authentication
* Custom Authentication Entry Point
* Access Control Validation

### Audit & Compliance

* Audit Logging
* User Activity Tracking
* Administrative Action Logging

### Documentation

* Swagger / OpenAPI
* Postman Collection

---

## Technology Stack

### Backend

* Java 21
* Spring Boot 3
* Spring Security
* Spring Data JPA

### Database

* PostgreSQL

### Infrastructure

* Docker
* Docker Compose

### Documentation

* Swagger OpenAPI

### Build Tool

* Maven

### Testing

* JUnit 5
* Mockito

### CI/CD

* GitHub Actions

---

## Architecture

### High-Level Architecture

User
↓
Authentication API
↓
Spring Security
↓
JWT Validation
↓
IAM Service
↓
PostgreSQL

### Authentication Flow

1. User submits username and password.
2. Spring Security authenticates credentials.
3. JWT Access Token is generated.
4. Refresh Token is issued.
5. Client stores tokens.
6. Protected APIs require valid JWT token.
7. Authorization is determined by assigned roles and permissions.

---

## Database Design

### Users

Stores user information.

### Roles

Stores system roles.

Examples:

* ADMIN
* USER
* AUDITOR

### Permissions

Stores fine-grained permissions.

Examples:

* USER_READ
* USER_CREATE
* USER_UPDATE
* USER_DELETE

### User Roles

Maps users to roles.

### Refresh Tokens

Stores active refresh tokens.

### Audit Logs

Stores user activities and administrative actions.

---

## Project Structure

src/main/java/com/example/iam

├── controller

├── service

├── repository

├── entity

├── dto

├── security

├── config

├── exception

├── audit

└── util

---

## API Endpoints

### Authentication

POST /api/auth/register

POST /api/auth/login

POST /api/auth/refresh

POST /api/auth/logout

### User Management

GET /api/users

GET /api/users/{id}

POST /api/users

PUT /api/users/{id}

DELETE /api/users/{id}

### Role Management

GET /api/roles

POST /api/roles

POST /api/users/{id}/roles

DELETE /api/users/{id}/roles

### Audit Logs

GET /api/audit-logs

---

## Security Design

The application uses JWT-based stateless authentication.

Security features include:

* Password hashing with BCrypt
* JWT access tokens
* Refresh token rotation
* Role-based authorization
* Endpoint protection
* Custom exception handling

---

## Running with Docker

### Build

docker compose build

### Start

docker compose up -d

### Stop

docker compose down

---

## Environment Variables

DATABASE_URL

DATABASE_USERNAME

DATABASE_PASSWORD

JWT_SECRET

JWT_EXPIRATION

REFRESH_TOKEN_EXPIRATION

---

## Swagger Documentation

Swagger UI:

http://localhost:8080/swagger-ui.html

OpenAPI:

http://localhost:8080/v3/api-docs

---

## Testing

Run unit tests:

mvn test

Generate test report:

mvn verify

---

## Future Enhancements

* OAuth2 Integration
* OpenID Connect
* LDAP Integration
* Active Directory Integration
* Single Sign-On (SSO)
* Multi-Factor Authentication (MFA)
* Kubernetes Deployment
* Event-Driven Architecture
* Kafka Integration

---

## Enterprise Use Cases

This project simulates enterprise IAM processes:

* Employee Onboarding
* Employee Offboarding
* User Provisioning
* User De-Provisioning
* Role Assignment
* Access Approval Workflow
* Centralized Authentication
* Security Compliance Auditing

---

## Author

Phuchit Kardthenchai

Software Engineer

Java | Spring Boot | Microservices | IAM | Enterprise Integration
