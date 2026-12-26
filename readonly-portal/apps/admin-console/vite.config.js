import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';
export default defineConfig({ plugins:[react()], root: path.resolve(process.cwd(),'apps/admin-console'), build:{ outDir:path.resolve(process.cwd(),'apps/admin-console/dist'), emptyOutDir:true } });
