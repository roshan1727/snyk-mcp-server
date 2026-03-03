"""
Snyk MCP Server - Flask Application

Flask-based MCP server with HTTP/SSE transport for SAP BTP deployment.
Provides a single /mcp endpoint that handles all Snyk tool operations.

Usage:
    Set SNYK_TOKEN environment variable with your Snyk API token
    Run with: python app.py
    Or deploy to SAP BTP using gunicorn
"""

import os
import json
import asyncio
from flask import Flask, request, jsonify, Response
from flask_cors import CORS
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

from snyk_mcp_server.server import handle_mcp_request, request_handler


app = Flask(__name__)
CORS(app)


@app.route("/mcp", methods=["POST"])
def mcp_endpoint():
    """
    Main MCP endpoint that handles all tool operations.

    This endpoint accepts JSON-RPC 2.0 requests and routes them to the
    appropriate Snyk tool based on the method and parameters specified.

    Request format:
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

    Response format:
    {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [
                {
                    "type": "text",
                    "text": "{\"projects\": [...]}"
                }
            ]
        }
    }
    """
    try:
        request_data = request.get_json()

        if not request_data:
            return jsonify({
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32700,
                    "message": "Parse error: Request body must be valid JSON"
                }
            }), 400

        # Handle the request asynchronously
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            response = loop.run_until_complete(handle_mcp_request(request_data))
        finally:
            loop.close()

        return jsonify(response)

    except Exception as e:
        return jsonify({
            "jsonrpc": "2.0",
            "id": None,
            "error": {
                "code": -32603,
                "message": f"Internal error: {str(e)}"
            }
        }), 500


@app.route("/mcp", methods=["GET"])
def mcp_get():
    """
    GET endpoint for MCP server info.

    Returns server capabilities and available tools.
    """
    return jsonify({
        "name": "snyk-mcp-server",
        "version": "1.0.0",
        "description": "MCP server for Snyk security operations",
        "transport": "http",
        "tools_count": len(request_handler.registry.list_tools()),
        "endpoints": {
            "POST": "/mcp - Execute MCP tools",
            "GET": "/mcp - Server info",
            "GET": "/health - Health check"
        }
    })


@app.route("/health", methods=["GET"])
def health_check():
    """
    Health check endpoint for SAP BTP deployment.
    """
    # Check if SNYK_TOKEN is configured
    snyk_token = os.getenv("SNYK_TOKEN")
    status = "healthy" if snyk_token else "degraded"

    return jsonify({
        "status": status,
        "snyk_token_configured": bool(snyk_token),
        "server": "snyk-mcp-server",
        "version": "1.0.0"
    })


@app.route("/", methods=["GET"])
def root():
    """
    Root endpoint with server information.
    """
    return jsonify({
        "message": "Snyk MCP Server",
        "version": "1.0.0",
        "description": "Model Context Protocol server for Snyk security operations",
        "docs": "See /mcp endpoint for MCP protocol",
        "health": "/health"
    })


if __name__ == "__main__":
    # Local development server
    port = int(os.getenv("PORT", 8080))
    debug = os.getenv("FLASK_DEBUG", "false").lower() == "true"

    print(f"Starting Snyk MCP Server on port {port}")
    print(f"Snyk Token configured: {bool(os.getenv('SNYK_TOKEN'))}")

    app.run(host="0.0.0.0", port=port, debug=debug)
