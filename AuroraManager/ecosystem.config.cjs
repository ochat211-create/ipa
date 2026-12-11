module.exports = {
  apps: [
    {
      name: 'aurora-ios-manager',
      script: 'backend/server.js',
      cwd: '/root/AuroraManager',
      instances: 1,
      exec_mode: 'fork',
      autorestart: true,
      watch: false,
      max_memory_restart: '512M',
      env: {
        NODE_ENV: 'production',
      },
      out_file: '/root/AuroraManager/logs/out.log',
      error_file: '/root/AuroraManager/logs/error.log',
      merge_logs: true,
      time: true,
    },
  ],
};
