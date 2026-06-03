using LoginPage.Data;
using LoginPage.DTOs;
using LoginPage.Models;
using LoginPage.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace LoginPage.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class LoginController : ControllerBase
    {
        private readonly ApplicationDbContext _context;
        private readonly JwtService _jwtService;

        public LoginController(ApplicationDbContext context, JwtService jwtService)
        {
            _context = context;
            _jwtService = jwtService;
        }

        // REGISTER
        [HttpPost("register")]
        public async Task<IActionResult> Register(RegisterDto dto)
        {
            // Check email already exists
            var existingUser = await _context.Users
                .FirstOrDefaultAsync(x => x.Email == dto.Email);

            if (existingUser != null)
            {
                return BadRequest("Email already exists");
            }

            // Hash Password
            string password = BCrypt.Net.BCrypt.HashPassword(dto.Password);

            // Create User
            var user = new User
            {
                FullName = dto.FullName,
                Email = dto.Email,
                Password = password
            };

            // Save to DB
            _context.Users.Add(user);

            await _context.SaveChangesAsync();

            return Ok(new
            {
                Message = "Registration Successful"
            });
        }

        // LOGIN
        [HttpPost("login")]
        public async Task<IActionResult> Login(LoginDto dto)
        {
            var user = await _context.Users
                .FirstOrDefaultAsync(x => x.Email == dto.Email);

            if (user == null)
            {
                return Unauthorized("Invalid Email");
            }

            // Verify Password
            bool isPasswordValid =
                BCrypt.Net.BCrypt.Verify(dto.Password, user.Password);

            if (!isPasswordValid)
            {
                return Unauthorized("Invalid Password");
            }

            var token = _jwtService.GenerateToken(user);

            return Ok(new
            {
                Message = "Login Successful",
                Token = token
            });
        }
    }
}