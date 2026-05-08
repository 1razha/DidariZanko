# AgriLib Setup Guide

## Quick Start

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Set up environment variables:**
   
   Edit `.env` file and replace:
   ```
   SECRET_KEY=your-secret-key-change-this-to-something-random-and-unique
   ```
   
   With a secure random string (you can generate one):
   ```bash
   # On PowerShell:
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
   
   Then copy the output to `.env` file

3. **Run the app:**
   ```bash
   python app.py
   ```

4. **Access the app:**
   - Frontend: http://localhost:5000
   - Admin Panel: http://localhost:5000/admin
   - API Health: http://localhost:5000/api/health
   - API Docs: Available in API endpoints

## Default Credentials

- **Admin Email:** admin@agrilib.com
- **Admin Password:** admin123

## Important Notes

⚠️ **NEVER commit `.env` file to git** - it's already in `.gitignore`

⚠️ **Change the SECRET_KEY** in production to a secure random value

## Troubleshooting

### "Token invalid or expired" Error
- Make sure `SECRET_KEY` is set in `.env` file
- Restart the app after changing `.env`
- Log in again to get a fresh token

### Database Issues
- Delete `agrilib.db` to reset database
- Run app again to reinitialize

### Port Already in Use
Change port in `app.py` line 1072: `app.run(..., port=5001)`
