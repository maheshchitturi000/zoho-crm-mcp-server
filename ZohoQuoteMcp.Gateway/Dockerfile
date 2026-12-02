FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY ZohoQuoteMcp.Gateway/*.csproj ./ZohoQuoteMcp.Gateway/
RUN dotnet restore ./ZohoQuoteMcp.Gateway/ZohoQuoteMcp.Gateway.csproj
COPY ZohoQuoteMcp.Gateway/. ./ZohoQuoteMcp.Gateway/
RUN dotnet publish ./ZohoQuoteMcp.Gateway/ZohoQuoteMcp.Gateway.csproj -c Release -o /app/publish --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS final
WORKDIR /app
ENV ASPNETCORE_URLS=http://+:8080
EXPOSE 8080
COPY --from=build /app/publish .
RUN mkdir -p /data/keys && chown -R $APP_UID:$APP_UID /data
USER $APP_UID
ENTRYPOINT ["dotnet", "ZohoQuoteMcp.Gateway.dll"]
