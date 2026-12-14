export const logs = [];
export const logger = { log: (...args) => logs.push(args.join(' ')) };
