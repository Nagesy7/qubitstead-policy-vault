export declare const MCP_PROTOCOL_VERSION: string;
export declare const MCP_SERVER_INFO: Readonly<{ name: string; version: string }>;
export declare const MCP_TOOLS: readonly any[];
export declare function handleMcpRequest(req: any, opts?: { fetch?: typeof fetch; registry?: any }): Promise<any>;
