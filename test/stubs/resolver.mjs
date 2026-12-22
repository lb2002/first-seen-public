export default class Resolver { constructor() { this.defs = {}; } define(k, f) { this.defs[k] = f; } getDefinitions() { return this.defs; } }
