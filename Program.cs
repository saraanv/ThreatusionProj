using ThreatusionProj.Application;
using ThreatusionProj.Data;
using ThreatusionProj.Infrastructure;
using ThreatusionProj.WebApi;

var builder = WebApplication.CreateBuilder(args);

var secretsPath = Path.Combine(
    builder.Environment.ContentRootPath,
    "secrets.json");


builder.Configuration.AddJsonFile(
    secretsPath,
    optional: false,
    reloadOnChange: true);


builder.Services.AddApplication();
builder.Services.AddData(builder.Configuration);
builder.Services.AddInfrastructure(builder.Configuration);
builder.Services.AddWebApi();

var app = builder.Build();

app.UseWebApi();

app.Run();

public partial class Program { }
