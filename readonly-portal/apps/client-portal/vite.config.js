import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';
export default defineConfig({ plugins:[react()], root: path.resolve(process.cwd(),'apps/client-portal'), build:{ outDir:path.resolve(process.cwd(),'apps/client-portal/dist'), emptyOutDir:true } });
