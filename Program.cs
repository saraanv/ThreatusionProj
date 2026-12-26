using ThreatusionProj.Application;
using ThreatusionProj.Data;
using ThreatusionProj.Infrastructure;
using ThreatusionProj.WebApi;

var builder = WebApplication.CreateBuilder(args);
builder.Configuration.AddJsonFile("secrets.json", optional: true, reloadOnChange: true);
builder.Services.AddApplication();
builder.Services.AddData(builder.Configuration);
builder.Services.AddInfrastructure(builder.Configuration);
builder.Services.AddWebApi();

var app = builder.Build();
app.UseWebApi();
app.Run();

public partial class Program { }
