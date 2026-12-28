const { Pool } = require('pg');
const bcrypt = require('bcryptjs');

if (!process.env.DATABASE_URL) {
    console.error("Error Crítico: La variable de entorno DATABASE_URL no está definida.");
    process.exit(1);
}

const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false }
});

const init = async () => {
    try {
        console.log('Iniciando conexión y configuración de la base de datos...');
        
        // --- CREACIÓN/ACTUALIZACIÓN DE LA TABLA usuarios ---
        await pool.query(`
            CREATE TABLE IF NOT EXISTS usuarios (
                id SERIAL PRIMARY KEY,
                nombre TEXT NOT NULL,
                usuario TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                rol TEXT NOT NULL,
                dias_vacaciones_anuales INTEGER DEFAULT 20,
                dias_compensatorios INTEGER DEFAULT 0 NOT NULL,
                fecha_contratacion DATE
            );
        `);
        
        // --- NOVEDAD: SCRIPT PARA AÑADIR LA COLUMNA departamento SI NO EXISTE ---
        const resColDepto = await pool.query("SELECT 1 FROM information_schema.columns WHERE table_name='usuarios' AND column_name='departamento'");
        if (resColDepto.rowCount === 0) {
            await pool.query("ALTER TABLE usuarios ADD COLUMN departamento TEXT");
            console.log('Columna "departamento" añadida a la tabla usuarios.');
        }

        // --- NOVEDAD: AÑADIMOS RESTRICCIÓN PARA LOS VALORES DE DEPARTAMENTO ---
        try {
            await pool.query(`ALTER TABLE usuarios DROP CONSTRAINT IF EXISTS usuarios_departamento_check;`);
            await pool.query(`ALTER TABLE usuarios ADD CONSTRAINT usuarios_departamento_check CHECK(departamento IN ('comercial', 'almacén', 'oficina', NULL));`);
            console.log('Restricción de departamentos actualizada correctamente.');
        } catch(err) {
            console.warn('Advertencia al actualizar restricción de departamentos:', err.message);
        }

        // --- SCRIPT PARA AÑADIR dias_compensatorios SI NO EXISTE ---
        const resColComp = await pool.query("SELECT 1 FROM information_schema.columns WHERE table_name='usuarios' AND column_name='dias_compensatorios'");
        if (resColComp.rowCount === 0) {
            await pool.query("ALTER TABLE usuarios ADD COLUMN dias_compensatorios INTEGER DEFAULT 0 NOT NULL");
            console.log('Columna "dias_compensatorios" añadida a la tabla usuarios.');
        }
        
        // --- SCRIPT PARA AÑADIR fecha_contratacion SI NO EXISTE ---
        const resColContratacion = await pool.query("SELECT 1 FROM information_schema.columns WHERE table_name='usuarios' AND column_name='fecha_contratacion'");
        if (resColContratacion.rowCount === 0) {
            await pool.query("ALTER TABLE usuarios ADD COLUMN fecha_contratacion DATE");
            console.log('Columna "fecha_contratacion" añadida a la tabla usuarios.');
        }

        await pool.query(`ALTER TABLE usuarios ALTER COLUMN dias_vacaciones_anuales SET DEFAULT 20;`);
        console.log('Valor por defecto de "dias_vacaciones_anuales" asegurado en 20.');

        try {
            await pool.query(`ALTER TABLE usuarios DROP CONSTRAINT IF EXISTS usuarios_rol_check;`);
            await pool.query(`ALTER TABLE usuarios ADD CONSTRAINT usuarios_rol_check CHECK(rol IN ('empleado', 'admin', 'gestor_vacaciones'));`);
            console.log('Restricción de roles actualizada correctamente.');
        } catch (err) {
            console.warn('Advertencia al actualizar restricción de roles:', err.message);
        }

        // --- CREACIÓN DE OTRAS TABLAS ---
        await pool.query(`
            CREATE TABLE IF NOT EXISTS registros (
                id SERIAL PRIMARY KEY,
                usuario_id INTEGER REFERENCES usuarios(id) ON DELETE CASCADE,
                fecha_hora TIMESTAMPTZ NOT NULL,
                tipo TEXT NOT NULL CHECK(tipo IN ('entrada', 'salida')),
                foto_path TEXT,
                es_modificado BOOLEAN DEFAULT FALSE,
                fecha_hora_original TIMESTAMPTZ,
                modificado_por_admin_id INTEGER REFERENCES usuarios(id),
                fecha_modificacion TIMESTAMPTZ,
                motivo_modificacion TEXT
            );
        `);

        // --- NOVEDAD: Script para añadir las columnas de geolocalización si no existen ---
        const resColLat = await pool.query("SELECT 1 FROM information_schema.columns WHERE table_name='registros' AND column_name='latitud'");
        if (resColLat.rowCount === 0) {
            await pool.query("ALTER TABLE registros ADD COLUMN latitud DECIMAL(9, 6)");
            console.log('Columna "latitud" añadida a la tabla registros.');
        }
        
        const resColLon = await pool.query("SELECT 1 FROM information_schema.columns WHERE table_name='registros' AND column_name='longitud'");
        if (resColLon.rowCount === 0) {
            await pool.query("ALTER TABLE registros ADD COLUMN longitud DECIMAL(10, 6)");
            console.log('Columna "longitud" añadida a la tabla registros.');
        }

        await pool.query(`
            CREATE TABLE IF NOT EXISTS vacaciones (
                id SERIAL PRIMARY KEY,
                usuario_id INTEGER REFERENCES usuarios(id) ON DELETE CASCADE,
                fecha_inicio DATE NOT NULL,
                fecha_fin DATE NOT NULL,
                estado TEXT NOT NULL DEFAULT 'pendiente',
                comentarios TEXT
            );
        `);
        
        const resColEstado = await pool.query("SELECT 1 FROM information_schema.columns WHERE table_name='vacaciones' AND column_name='estado'");
        if (resColEstado.rowCount === 0) {
            await pool.query("ALTER TABLE vacaciones ADD COLUMN estado TEXT NOT NULL DEFAULT 'pendiente'");
        }
        
        await pool.query("ALTER TABLE vacaciones DROP CONSTRAINT IF EXISTS vacaciones_estado_check;");
        await pool.query("ALTER TABLE vacaciones ADD CONSTRAINT vacaciones_estado_check CHECK(estado IN ('aprobada', 'pendiente', 'rechazada'));");
        console.log('Tabla "vacaciones" actualizada con estados.');

        await pool.query(`
            CREATE TABLE IF NOT EXISTS justificantes (
                id SERIAL PRIMARY KEY,
                usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
                fecha_inicio DATE NOT NULL,
                fecha_fin DATE NOT NULL,
                motivo TEXT,
                archivo_path VARCHAR(255) NOT NULL,
                fecha_subida TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
            );
        `);
        console.log('Tabla "justificantes" asegurada.');

        await pool.query(`
            CREATE TABLE IF NOT EXISTS faltas (
                id SERIAL PRIMARY KEY,
                usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
                fecha_inicio DATE NOT NULL,
                fecha_fin DATE NOT NULL,
                motivo TEXT NOT NULL,
                fecha_registro TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
            );
        `);
        console.log('Tabla "faltas" asegurada.');

        await pool.query(`
            CREATE TABLE IF NOT EXISTS festivos (
                id SERIAL PRIMARY KEY,
                fecha DATE UNIQUE NOT NULL,
                descripcion TEXT
            );
        `);
        console.log('Tabla "festivos" asegurada.');

        // --- Historial de ajustes de días (compensatorios por festivos, correcciones, etc.) ---
        await pool.query(`
            CREATE TABLE IF NOT EXISTS ajustes_dias (
                id SERIAL PRIMARY KEY,
                usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
                dias INTEGER NOT NULL,
                motivo TEXT NOT NULL,
                fecha TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
                admin_id INTEGER REFERENCES usuarios(id) ON DELETE SET NULL
            );
        `);
        // Migración: si la tabla está vacía, vuelca el saldo actual de dias_compensatorios
        // como primera fila de cada trabajador para no perder días ya concedidos.
        const resAjustes = await pool.query('SELECT COUNT(*)::int AS n FROM ajustes_dias');
        if (resAjustes.rows[0].n === 0) {
            await pool.query(`
                INSERT INTO ajustes_dias (usuario_id, dias, motivo)
                SELECT id, dias_compensatorios, 'Saldo inicial (migración)'
                FROM usuarios WHERE dias_compensatorios <> 0
            `);
            console.log('Tabla "ajustes_dias" creada y saldo compensatorio migrado.');
        }
        console.log('Tabla "ajustes_dias" asegurada.');

        // Días de vacaciones no consumidos que se trasladan de un año al siguiente.
        await pool.query(`
            CREATE TABLE IF NOT EXISTS vacaciones_arrastre (
                id SERIAL PRIMARY KEY,
                usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
                anio_origen INTEGER NOT NULL,
                dias NUMERIC(5,1) NOT NULL,
                fecha TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(usuario_id, anio_origen)
            );
        `);
        console.log('Tabla "vacaciones_arrastre" asegurada.');

        await pool.query(`
            CREATE TABLE IF NOT EXISTS nominas (
                id SERIAL PRIMARY KEY,
                usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
                mes INTEGER NOT NULL CHECK (mes >= 1 AND mes <= 12),
                anio INTEGER NOT NULL,
                nombre_archivo VARCHAR(255) NOT NULL,
                archivo_path VARCHAR(512) NOT NULL,
                fecha_subida TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(usuario_id, mes, anio)
            );
        `);
        console.log("Tabla 'nominas' asegurada y lista.");

        // --- CREACIÓN DEL USUARIO ADMIN POR DEFECTO (solo en BD nueva) ---
        const adminUser = 'admin';
        const res = await pool.query('SELECT * FROM usuarios WHERE usuario = $1', [adminUser]);
        if (res.rowCount === 0) {
            // Contraseña desde ADMIN_PASSWORD; si no se define, se genera una aleatoria (nunca un valor conocido).
            const adminPass = process.env.ADMIN_PASSWORD || require('crypto').randomBytes(9).toString('base64url');
            const hash = await bcrypt.hash(adminPass, 10);
            await pool.query(
                'INSERT INTO usuarios (nombre, usuario, password, rol, fecha_contratacion) VALUES ($1, $2, $3, $4, $5)',
                ['Administrador', adminUser, hash, 'admin', new Date().toISOString().split('T')[0]]
            );
            if (process.env.ADMIN_PASSWORD) {
                console.log('Usuario administrador creado con la contraseña de ADMIN_PASSWORD.');
            } else {
                console.log(`Usuario administrador creado. Contraseña temporal: ${adminPass}  (cámbiala cuanto antes)`);
            }
        }
        console.log('¡Base de datos lista!');
    } catch (err) {
        console.error('Error fatal durante la inicialización de la base de datos:', err.stack);
        process.exit(1); 
    }
};

module.exports = {
    query: (text, params) => pool.query(text, params),
    init: init,
};