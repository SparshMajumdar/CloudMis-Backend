# CloudMIS Auth API

### `POST /api/auth/register`
Registers a new user.

**Body:**
```json
{
  "fullName": "John Doe",
  "email": "john@example.com",
  "password": "123456",
  "awsAccountId": "123456789012",
  "organization": "CloudCorp"
}
