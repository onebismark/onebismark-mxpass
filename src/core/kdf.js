// Encryption strength presets for new vaults (no engine code, so the create dialog stays light).
export const KDF_PRESETS = {
  standard: { label: 'Standard (Argon2id, 64 MiB)', memory: 64 * 1024 * 1024, iterations: 4, parallelism: 2 },
  strong: { label: 'Strong (Argon2id, 256 MiB, slower unlock)', memory: 256 * 1024 * 1024, iterations: 5, parallelism: 2 },
};
