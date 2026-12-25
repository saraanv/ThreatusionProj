using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application;
using ThreatusionProj.Data;
using ThreatusionProj.Services;

var builder = WebApplication.CreateBuilder(args);
builder.Configuration.AddJsonFile("secrets.json", optional: true, reloadOnChange: true);
builder.Services.AddDbContext<ThreatFusionDbContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString("ThreatFusionDb")));
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();
builder.Services.AddApplication();
builder.Services.AddRepositories();
builder.Services.AddHttpClient<INvdClient, NvdClient>(client =>
    client.BaseAddress = new Uri("https://services.nvd.nist.gov/rest/json/"));
builder.Services.AddHttpClient<ICisaKevClient, CisaKevClient>();

var app = builder.Build();
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}
app.MapControllers();
app.Run();

public partial class Program { }
