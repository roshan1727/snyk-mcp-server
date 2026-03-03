# Snyk MCP Server

Python-based Model Context Protocol (MCP) server for Snyk security operations. Deploy to SAP BTP or any HTTP server.

## Quick Start

### Local Development

```bash
# Install dependencies
pip install -r requirements.txt

# Set your Snyk API token
export SNYK_TOKEN=your-snyk-api-token

# Run the server
python -m snyk_mcp_server.app
```

### Deploy to SAP BTP

```bash
# Set environment variable
cf set-env snyk-mcp-server SNYK_TOKEN your-snyk-api-token

# Deploy
cf push -f manifest.yml
```

## Configuration

| Environment Variable | Description |
|---------------------|-------------|
| `SNYK_TOKEN` | Your Snyk API token (required) |
| `PORT` | Server port (default: 8080) |
| `FLASK_DEBUG` | Enable debug mode |

## MCP Endpoint Usage

The server provides a single `/mcp` endpoint that routes to all Snyk tools.

### Request Format

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "list_projects",
    "arguments": {
      "org_id": "your-org-id"
    }
  }
}
```

### Available Tools

| Tool | Description |
|------|-------------|
| `list_projects` | List all projects in an organization |
| `get_project` | Get project details |
| `delete_project` | Delete a project |
| `get_project_issues` | Get vulnerabilities for a project |
| `get_issue_details` | Get detailed issue information |
| `get_dependencies` | List project dependencies |
| `test_npm_package` | Test npm package for vulnerabilities |
| `test_pypi_package` | Test PyPI package for vulnerabilities |
| `test_maven_package` | Test Maven package for vulnerabilities |
| `test_container_image` | Test container image for vulnerabilities |
| `test_terraform` | Test Terraform for IaC issues |
| `test_kubernetes` | Test Kubernetes manifests |
| `test_cloudformation` | Test CloudFormation templates |
| `test_arm` | Test ARM templates |
| `monitor_project` | Enable project monitoring |
| `list_organizations` | List accessible organizations |
| `get_organization` | Get organization details |
| `list_targets` | List imported targets |
| `get_vulnerability_report` | Get vulnerability report |
| `get_sbom` | Get SBOM for project |
| `list_webhooks` | List webhooks |
| `create_webhook` | Create a webhook |

## Example: Update mcp.json

For local stdio testing:
```json
{
  "servers": {
    "Snyk": {
      "command": "python",
      "args": ["-m", "snyk_mcp_server.stdio"],
      "env": {
        "SNYK_TOKEN": "${SNYK_TOKEN}"
      }
    }
  }
}
```

For HTTP deployment (after SAP BTP deployment):
```json
{
  "servers": {
    "Snyk": {
      "type": "http",
      "url": "https://snyk-mcp-server.cfapps.<region>.hana.ondemand.com/mcp",
      "headers": {
        "Authorization": "Bearer ${SNYK_TOKEN}"
      }
    }
  }
}
```

## Testing the Server

```bash
# Test health endpoint
curl http://localhost:8080/health

# Test MCP endpoint with list_organizations
curl -X POST http://localhost:8080/mcp \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
      "name": "list_organizations",
      "arguments": {}
    }
  }'
```
