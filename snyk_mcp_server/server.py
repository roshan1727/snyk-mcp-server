"""
Snyk MCP Server - Main Server Implementation

This server implements the Model Context Protocol (MCP) for Snyk security operations.
It provides a single HTTP endpoint that routes requests to appropriate Snyk tools based
on the tool name specified in the JSON-RPC request.

The server supports:
- Project management (list, get, delete)
- Vulnerability testing (npm, pypi, maven, container, IaC)
- Continuous monitoring
- Organization management
- Reporting and SBOM generation
- Webhook management
"""

import os
import json
import asyncio
from typing import Dict, Any, Optional, Callable
from dataclasses import dataclass
from enum import Enum

# MCP Protocol types
class JSONRPCVersion(str, Enum):
    """JSON-RPC version constant"""
    V2_0 = "2.0"


@dataclass
class JSONRPCRequest:
    """Represents a JSON-RPC 2.0 request"""
    jsonrpc: str
    id: Any
    method: str
    params: Optional[Dict[str, Any]] = None


@dataclass
class JSONRPCResponse:
    """Represents a JSON-RPC 2.0 response"""
    jsonrpc: str
    id: Any
    result: Optional[Any] = None
    error: Optional[Dict[str, Any]] = None


class MCPError:
    """MCP Error codes and messages"""
    PARSE_ERROR = (-32700, "Parse error")
    INVALID_REQUEST = (-32600, "Invalid request")
    METHOD_NOT_FOUND = (-32601, "Method not found")
    INVALID_PARAMS = (-32602, "Invalid params")
    INTERNAL_ERROR = (-32603, "Internal error")


class ToolRegistry:
    """
    Registry of all available Snyk MCP tools.

    This class maps tool names to their corresponding functions and
    provides the tool definitions for MCP protocol discovery.
    """

    def __init__(self):
        """Initialize the tool registry with all available tools."""
        # Import tools module
        from . import tools as snyk_tools

        # Map of tool name -> (function, parameter schema)
        self._tools: Dict[str, Callable] = {
            # Project tools
            "list_projects": snyk_tools.list_projects,
            "get_project": snyk_tools.get_project,
            "delete_project": snyk_tools.delete_project,

            # Issue tools
            "get_project_issues": snyk_tools.get_project_issues,
            "get_issue_details": snyk_tools.get_issue_details,

            # Dependency tools
            "get_dependencies": snyk_tools.get_dependencies,

            # Test tools
            "test_npm_package": snyk_tools.test_npm_package,
            "test_pypi_package": snyk_tools.test_pypi_package,
            "test_maven_package": snyk_tools.test_maven_package,
            "test_container_image": snyk_tools.test_container_image,
            "test_terraform": snyk_tools.test_terraform,
            "test_kubernetes": snyk_tools.test_kubernetes,
            "test_cloudformation": snyk_tools.test_cloudformation,
            "test_arm": snyk_tools.test_arm,

            # Monitor tools
            "monitor_project": snyk_tools.monitor_project,

            # Organization tools
            "list_organizations": snyk_tools.list_organizations,
            "get_organization": snyk_tools.get_organization,

            # Target tools
            "list_targets": snyk_tools.list_targets,

            # Reporting tools
            "get_vulnerability_report": snyk_tools.get_vulnerability_report,
            "get_sbom": snyk_tools.get_sbom,

            # Webhook tools
            "list_webhooks": snyk_tools.list_webhooks,
            "create_webhook": snyk_tools.create_webhook,
        }

        # MCP tool definitions (for discovery)
        self._tool_definitions = [
            # Project tools
            {
                "name": "list_projects",
                "description": "List all projects in a Snyk organization. Use this to discover what repositories/packages are being monitored by Snyk.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "name": {"type": "string", "description": "Optional filter to search for projects by name"}
                    },
                    "required": ["org_id"]
                }
            },
            {
                "name": "get_project",
                "description": "Get detailed information about a specific Snyk project including vulnerability counts and scan history.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "project_id": {"type": "string", "description": "The project ID to retrieve"}
                    },
                    "required": ["org_id", "project_id"]
                }
            },
            {
                "name": "delete_project",
                "description": "Delete a project from Snyk monitoring. WARNING: This is a destructive operation.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "project_id": {"type": "string", "description": "The project ID to delete"}
                    },
                    "required": ["org_id", "project_id"]
                }
            },
            # Issue tools
            {
                "name": "get_project_issues",
                "description": "Get all security issues (vulnerabilities, license issues) for a specific project.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "project_id": {"type": "string", "description": "The project ID"},
                        "issue_type": {"type": "string", "description": "Filter by issue type (vuln, license, config)"},
                        "severity": {"type": "string", "description": "Filter by severity (critical, high, medium, low)"}
                    },
                    "required": ["org_id", "project_id"]
                }
            },
            {
                "name": "get_issue_details",
                "description": "Get detailed information about a specific security issue including CVE/CWE identifiers and remediation.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "issue_id": {"type": "string", "description": "The issue ID (e.g., SNYK-XXXX-12345)"}
                    },
                    "required": ["org_id", "issue_id"]
                }
            },
            # Dependency tools
            {
                "name": "get_dependencies",
                "description": "Get all dependencies for a project including transitive dependencies and license info.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "project_id": {"type": "string", "description": "The project ID"}
                    },
                    "required": ["org_id", "project_id"]
                }
            },
            # Test tools
            {
                "name": "test_npm_package",
                "description": "Test an npm package for known vulnerabilities without adding it to Snyk.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "package_name": {"type": "string", "description": "The npm package name"},
                        "package_version": {"type": "string", "description": "Optional specific version"}
                    },
                    "required": ["org_id", "package_name"]
                }
            },
            {
                "name": "test_pypi_package",
                "description": "Test a PyPI (Python) package for known vulnerabilities.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "package_name": {"type": "string", "description": "The PyPI package name"},
                        "package_version": {"type": "string", "description": "Optional specific version"}
                    },
                    "required": ["org_id", "package_name"]
                }
            },
            {
                "name": "test_maven_package",
                "description": "Test a Maven (Java) package for known vulnerabilities.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "group_id": {"type": "string", "description": "Maven group ID (e.g., org.apache.commons)"},
                        "artifact_id": {"type": "string", "description": "Maven artifact ID"},
                        "version": {"type": "string", "description": "Optional specific version"}
                    },
                    "required": ["org_id", "group_id", "artifact_id"]
                }
            },
            {
                "name": "test_container_image",
                "description": "Test a container image for OS-level vulnerabilities.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "image_name": {"type": "string", "description": "Container image name"},
                        "tag": {"type": "string", "description": "Optional image tag"}
                    },
                    "required": ["org_id", "image_name"]
                }
            },
            {
                "name": "test_terraform",
                "description": "Test Terraform infrastructure code for security misconfigurations.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "file_content": {"type": "string", "description": "The Terraform file content"}
                    },
                    "required": ["org_id", "file_content"]
                }
            },
            {
                "name": "test_kubernetes",
                "description": "Test Kubernetes manifests for security misconfigurations.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "file_content": {"type": "string", "description": "The Kubernetes manifest content"}
                    },
                    "required": ["org_id", "file_content"]
                }
            },
            {
                "name": "test_cloudformation",
                "description": "Test CloudFormation templates for security misconfigurations.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "file_content": {"type": "string", "description": "The CloudFormation template content"}
                    },
                    "required": ["org_id", "file_content"]
                }
            },
            {
                "name": "test_arm",
                "description": "Test Azure Resource Manager (ARM) templates for security misconfigurations.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "file_content": {"type": "string", "description": "The ARM template content"}
                    },
                    "required": ["org_id", "file_content"]
                }
            },
            # Monitor tools
            {
                "name": "monitor_project",
                "description": "Capture and monitor the current state of a project for new vulnerabilities.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "project_id": {"type": "string", "description": "The project ID to monitor"}
                    },
                    "required": ["org_id", "project_id"]
                }
            },
            # Organization tools
            {
                "name": "list_organizations",
                "description": "List all Snyk organizations the authenticated user has access to.",
                "inputSchema": {
                    "type": "object",
                    "properties": {}
                }
            },
            {
                "name": "get_organization",
                "description": "Get details about a specific Snyk organization.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"}
                    },
                    "required": ["org_id"]
                }
            },
            # Target tools
            {
                "name": "list_targets",
                "description": "List all targets (repositories/projects) in a Snyk organization.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"}
                    },
                    "required": ["org_id"]
                }
            },
            # Reporting tools
            {
                "name": "get_vulnerability_report",
                "description": "Get a vulnerability report for an organization.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "severity": {"type": "string", "description": "Filter by severity"}
                    },
                    "required": ["org_id"]
                }
            },
            {
                "name": "get_sbom",
                "description": "Get Software Bill of Materials (SBOM) for a project in CycloneDX format.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "project_id": {"type": "string", "description": "The project ID"}
                    },
                    "required": ["org_id", "project_id"]
                }
            },
            # Webhook tools
            {
                "name": "list_webhooks",
                "description": "List all webhooks configured for an organization.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"}
                    },
                    "required": ["org_id"]
                }
            },
            {
                "name": "create_webhook",
                "description": "Create a webhook for an organization to receive security notifications.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "org_id": {"type": "string", "description": "The Snyk organization ID"},
                        "url": {"type": "string", "description": "The webhook URL"},
                        "secret": {"type": "string", "description": "Secret for webhook verification"}
                    },
                    "required": ["org_id", "url", "secret"]
                }
            },
        ]

    def get_tool(self, name: str) -> Optional[Callable]:
        """Get a tool function by name."""
        return self._tools.get(name)

    def list_tools(self) -> list:
        """Get list of all available tool definitions."""
        return self._tool_definitions

    def has_tool(self, name: str) -> bool:
        """Check if a tool exists."""
        return name in self._tools


class MCPRequestHandler:
    """
    Handles MCP JSON-RPC requests and routes them to appropriate tools.

    This class processes incoming JSON-RPC requests, validates them,
    executes the requested tool, and returns the response.
    """

    def __init__(self):
        """Initialize the request handler with a tool registry."""
        self.registry = ToolRegistry()

    def parse_request(self, request_data: Dict) -> JSONRPCRequest:
        """
        Parse and validate a JSON-RPC request.

        Args:
            request_data: Raw request data from client

        Returns:
            Parsed JSONRPCRequest object

        Raises:
            ValueError: If request is invalid
        """
        if not isinstance(request_data, dict):
            raise ValueError("Request must be a JSON object")

        if request_data.get("jsonrpc") != "2.0":
            raise ValueError("Invalid JSON-RPC version")

        if "method" not in request_data:
            raise ValueError("Missing method field")

        return JSONRPCRequest(
            jsonrpc=request_data.get("jsonrpc", "2.0"),
            id=request_data.get("id"),
            method=request_data.get("method"),
            params=request_data.get("params", {})
        )

    def create_response(self, request_id: Any, result: Any = None,
                        error: tuple = None) -> Dict:
        """
        Create a JSON-RPC response.

        Args:
            request_id: The request ID to respond to
            result: The result data (if successful)
            error: Tuple of (code, message) if error

        Returns:
            JSON-RPC response dictionary
        """
        response = {
            "jsonrpc": "2.0",
            "id": request_id
        }

        if error:
            response["error"] = {
                "code": error[0],
                "message": error[1]
            }
        else:
            response["result"] = result

        return response

    async def handle_request(self, request_data: Dict) -> Dict:
        """
        Handle a single JSON-RPC request.

        Args:
            request_data: Raw request data

        Returns:
            JSON-RPC response dictionary
        """
        try:
            # Parse the request
            request = self.parse_request(request_data)
        except ValueError as e:
            return self.create_response(
                request_data.get("id"),
                error=(MCPError.PARSE_ERROR[0], str(e))
            )

        # Handle special MCP methods
        if request.method == "tools/list":
            return self.create_response(
                request.id,
                result={"tools": self.registry.list_tools()}
            )

        if request.method == "tools/call":
            return await self.handle_tool_call(request)

        if request.method == "initialize":
            return self.handle_initialize(request)

        # Unknown method
        return self.create_response(
            request.id,
            error=MCPError.METHOD_NOT_FOUND
        )

    async def handle_tool_call(self, request: JSONRPCRequest) -> Dict:
        """
        Handle a tool call request.

        Args:
            request: The JSON-RPC request

        Returns:
            JSON-RPC response with tool result
        """
        if not request.params:
            return self.create_response(
                request.id,
                error=MCPError.INVALID_PARAMS
            )

        tool_name = request.params.get("name")
        tool_args = request.params.get("arguments", {})

        if not tool_name:
            return self.create_response(
                request.id,
                error=("invalid_params", "Tool name is required")
            )

        # Get the tool function
        tool_func = self.registry.get_tool(tool_name)
        if not tool_func:
            return self.create_response(
                request.id,
                error=("not_found", f"Tool '{tool_name}' not found")
            )

        try:
            # Execute the tool (run in executor for sync functions)
            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(None, tool_func, **tool_args)

            return self.create_response(
                request.id,
                result={
                    "content": [
                        {
                            "type": "text",
                            "text": result
                        }
                    ]
                }
            )
        except Exception as e:
            return self.create_response(
                request.id,
                error=("tool_error", str(e))
            )

    def handle_initialize(self, request: JSONRPCRequest) -> Dict:
        """
        Handle the initialize request (MCP handshake).

        Args:
            request: The JSON-RPC request

        Returns:
            JSON-RPC response with server capabilities
        """
        return self.create_response(
            request.id,
            result={
                "protocolVersion": "2024-11-05",
                "serverInfo": {
                    "name": "snyk-mcp-server",
                    "version": "1.0.0"
                },
                "capabilities": {
                    "tools": {
                        "listTools": True,
                        "callTool": True
                    }
                }
            }
        )


# Create global handler instance
request_handler = MCPRequestHandler()


async def handle_mcp_request(request_data: Dict) -> Dict:
    """
    Main entry point for handling MCP requests.

    This function is called by the Flask app to process incoming MCP requests.
    It routes to the appropriate handler based on the JSON-RPC method.

    Args:
        request_data: The JSON-RPC request as a dictionary

    Returns:
        JSON-RPC response as a dictionary
    """
    return await request_handler.handle_request(request_data)
