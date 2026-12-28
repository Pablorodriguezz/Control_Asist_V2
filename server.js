const express = require('express');
const cors = require('cors');
const path = require('path');
const multer = require('multer');
const db = require('./database.js');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { DateTime } = require('luxon');
// --- LÍNEA CORREGIDA ---
const { S3Client, PutObjectCommand, DeleteObjectCommand } = require("@aws-sdk/client-s3");
const crypto = require('crypto');

// En server.js, pégalo después de la línea de 'crypto'

const calcularBalance = async (usuarioId, anioActual) => {
    const resUsuario = await db.query('SELECT dias_vacaciones_anuales, fecha_contratacion FROM usuarios WHERE id = $1', [usuarioId]);
    if (resUsuario.rowCount === 0) throw new Error('Usuario no encontrado');

    const usuario = resUsuario.rows[0];
    let diasAnualesBase = usuario.dias_vacaciones_anuales || 20;

    // Prorrateo de días si el usuario fue contratado este año
    if (usuario.fecha_contratacion && new Date(usuario.fecha_contratacion).getFullYear() === anioActual) {
        const fechaInicio = DateTime.fromJSDate(new Date(usuario.fecha_contratacion));
        const finDeAnio = DateTime.fromObject({ year: anioActual, month: 12, day: 31 });
        const diasTrabajados = finDeAnio.diff(fechaInicio, 'days').toObject().days + 1;
        const diasDelAnio = DateTime.fromObject({ year: anioActual }).isInLeapYear ? 366 : 365;
        const diasProrrateados = (diasTrabajados / diasDelAnio) * (usuario.dias_vacaciones_anuales || 20);
        // Redondear al medio día más cercano (e.g., 10.3 -> 10.5, 10.1 -> 10.0)
        diasAnualesBase = Math.round(diasProrrateados * 2) / 2;
    }

    // Días compensatorios = suma del historial de ajustes (no caducan).
    const resComp = await db.query('SELECT COALESCE(SUM(dias), 0)::int AS total FROM ajustes_dias WHERE usuario_id = $1', [usuarioId]);
    const compensatorios = resComp.rows[0].total || 0;

    // Días arrastrados del AÑO ANTERIOR (vacaciones no consumidas que no se pierden).
    // Solo el año inmediatamente anterior para que no se acumulen/multipliquen: cada
    // año se vuelve a trasladar el saldo neto que quede (ver /api/arrastrar-vacaciones).
    const resArr = await db.query(
        'SELECT COALESCE(SUM(dias), 0)::float AS total FROM vacaciones_arrastre WHERE usuario_id = $1 AND anio_origen = $2 - 1',
        [usuarioId, anioActual]);
    const arrastrados = parseFloat(resArr.rows[0].total) || 0;

    const diasTotales = diasAnualesBase + compensatorios + arrastrados;
    return diasTotales;
};

// --- NUEVA FUNCIÓN ---
// Calcula solo días de Lunes a Viernes
const calcularDiasLaborables = (fechaInicio, fechaFin) => {
    let start = DateTime.fromISO(fechaInicio);
    const end = DateTime.fromISO(fechaFin);
    let count = 0;
    while (start <= end) {
        // weekday: 1 es Lunes, 7 es Domingo
        if (start.weekday >= 1 && start.weekday <= 5) {
            count++;
        }
        start = start.plus({ days: 1 });
    }
    return count;
};

// Empareja entradas/salidas en orden cronológico. Devuelve los segundos trabajados
// por día y una lista de incidencias (fichajes incompletos o que cruzan medianoche),
// para que esos casos no se pierdan en silencio y el admin pueda revisarlos.
const procesarFichajes = (registros) => {
    const segundosPorDia = {};
    const incidencias = []; // { fecha, tipo }
    let entradaActual = null;

    for (const registro of registros) {
        const fecha = DateTime.fromJSDate(registro.fecha_hora);
        if (registro.tipo === 'entrada') {
            if (entradaActual) {
                // La entrada anterior nunca tuvo salida
                incidencias.push({ fecha: entradaActual.toISODate(), tipo: 'Entrada sin salida' });
            }
            entradaActual = fecha;
        } else if (registro.tipo === 'salida') {
            if (!entradaActual) {
                incidencias.push({ fecha: fecha.toISODate(), tipo: 'Salida sin entrada' });
            } else if (!entradaActual.hasSame(fecha, 'day')) {
                // Entrada un día y salida en otro: no se computan las horas
                incidencias.push({ fecha: entradaActual.toISODate(), tipo: 'Fichaje cruza medianoche' });
                entradaActual = null;
            } else {
                const duracion = fecha.diff(entradaActual, 'seconds').seconds;
                if (duracion > 0) {
                    const diaISO = entradaActual.toISODate();
                    segundosPorDia[diaISO] = (segundosPorDia[diaISO] || 0) + duracion;
                }
                entradaActual = null;
            }
        }
    }
    if (entradaActual) {
        incidencias.push({ fecha: entradaActual.toISODate(), tipo: 'Entrada sin salida' });
    }
    return { segundosPorDia, incidencias };
};

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
    console.error('Error Crítico: falta la variable de entorno JWT_SECRET. Defínela antes de arrancar.');
    process.exit(1);
}

app.use(cors());
app.use(express.json());
app.use(express.static('public'));

app.get('/', (req, res) => {
    res.status(200).send('OK: Health check passed');
});

const s3Client = new S3Client({
    region: 'auto',
    endpoint: process.env.AWS_ENDPOINT,
    credentials: {
        accessKeyId: process.env.AWS_ACCESS_KEY_ID,
        secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY,
    },
});

const storage = multer.memoryStorage();
const upload = multer({ storage });

function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (token == null) return res.sendStatus(401);
    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.sendStatus(403);
        req.user = user;
        next();
    });
}

// --- NOVEDAD: Nueva ruta para obtener info básica de un usuario (para fichaje rápido) ---
app.get('/api/usuario-info', async (req, res) => {
    const { usuarioId } = req.query;
    if (!usuarioId) {
        return res.status(400).json({ message: 'Falta el ID del usuario.' });
    }
    try {
        const result = await db.query("SELECT departamento FROM usuarios WHERE id = $1", [usuarioId]);
        if (result.rows.length === 0) {
            return res.status(404).json({ message: 'Usuario no encontrado.' });
        }
        res.json(result.rows[0]);
    } catch (err) {
        console.error("Error al obtener info del usuario:", err);
        res.status(500).json({ message: "Error del servidor." });
    }
});

// --- RUTA PARA EL PING / HEALTH CHECK ---
// Esta ruta es súper ligera y NO toca la base de datos.
// Su único propósito es responder a Uptime Robot para mantener despierto el servidor de Render.
app.get('/health', (req, res) => {
    res.status(200).json({ status: 'ok', message: 'Server is awake' });
});

// =================================================================
// RUTAS DE USUARIOS Y FICHAR (sin cambios)
// =================================================================


app.post('/api/login', async (req, res) => {
    const { usuario, password } = req.body;
    if (!usuario || !password) return res.status(400).json({ message: 'Usuario y contraseña requeridos.' });
    try {
        const result = await db.query('SELECT * FROM usuarios WHERE usuario = $1', [usuario]);
        if (result.rows.length === 0) return res.status(401).json({ message: 'Usuario o contraseña incorrectos' });
        
        const user = result.rows[0];
        const match = await bcrypt.compare(password, user.password);
        
        if (match) {
            // --- NOVEDAD: Añadimos 'departamento: user.departamento' al token ---
            const tokenPayload = { 
                id: user.id, 
                rol: user.rol, 
                nombre: user.nombre, 
                usuario: user.usuario, 
                departamento: user.departamento // Aquí está la clave
            };
            const token = jwt.sign(tokenPayload, JWT_SECRET, { expiresIn: '8h' });
            res.json({ token, rol: user.rol, nombre: user.nombre });
        } else {
            res.status(401).json({ message: 'Usuario o contraseña incorrectos' });
        }
    } catch (err) { 
        console.error("Error en login:", err);
        res.status(500).json({ message: 'Error del servidor' }); 
    }
});


// --- NUEVA RUTA PÚBLICA PARA OBTENER EMPLEADOS ---
// No necesita autenticación porque es para la pantalla de inicio.
app.get('/api/empleados-para-fichaje', async (req, res) => {
    try {
        // La consulta ahora tiene un WHERE para filtrar por departamento
        const sql = `
            SELECT id, nombre 
            FROM usuarios 
            WHERE rol = 'empleado' 
              AND (departamento = 'almacén' OR departamento = 'oficina') 
            ORDER BY nombre ASC
        `;
        const result = await db.query(sql);
        res.json(result.rows);
    } catch (err) {
        console.error("Error al obtener la lista de empleados para fichaje:", err);
        res.status(500).json({ message: "Error del servidor." });
    }
});

// --- NUEVA RUTA PARA PROCESAR EL FICHAJE RÁPIDO ---
// Usa el mismo middleware de 'upload' que la ruta '/api/fichar'
app.post('/api/fichar-rapido', upload.single('foto'), async (req, res) => {
    const { tipo, usuarioId, latitud, longitud } = req.body;
    const fecha_hora = new Date();

    if (!usuarioId || !req.file || !tipo) {
        return res.status(400).json({ message: 'Faltan datos para el fichaje.' });
    }

    try {
        const fileName = `${crypto.randomBytes(16).toString('hex')}.jpeg`;
        const putCommand = new PutObjectCommand({
            Bucket: process.env.R2_BUCKET_NAME, Key: fileName, Body: req.file.buffer, ContentType: req.file.mimetype
        });
        await s3Client.send(putCommand);
        
        const foto_path = `${process.env.R2_PUBLIC_URL}/${fileName}`;
        const sql = 'INSERT INTO registros (usuario_id, fecha_hora, tipo, foto_path, latitud, longitud) VALUES ($1, $2, $3, $4, $5, $6)';
        await db.query(sql, [usuarioId, fecha_hora, tipo, foto_path, latitud || null, longitud || null]);

        res.json({ message: `Fichaje de ${tipo} registrado correctamente.` });
    } catch (err) {
        console.error("Error al procesar el fichaje rápido:", err);
        res.status(500).json({ message: 'Error al procesar el fichaje.' });
    }
});

app.post('/api/fichar', authenticateToken, upload.single('foto'), async (req, res) => {
    const { tipo, latitud, longitud } = req.body;
    const usuario_id = req.user.id;
    const fecha_hora = new Date();
    
    if (!req.file || !tipo) return res.status(400).json({ message: 'Faltan datos.' });
    
    try {
        const fileName = `${crypto.randomBytes(16).toString('hex')}.jpeg`;
        const putCommand = new PutObjectCommand({ Bucket: process.env.R2_BUCKET_NAME, Key: fileName, Body: req.file.buffer, ContentType: req.file.mimetype });
        await s3Client.send(putCommand);
        const foto_path = `${process.env.R2_PUBLIC_URL}/${fileName}`;
        
        const sql = 'INSERT INTO registros (usuario_id, fecha_hora, tipo, foto_path, latitud, longitud) VALUES ($1, $2, $3, $4, $5, $6)';
        await db.query(sql, [usuario_id, fecha_hora, tipo, foto_path, latitud || null, longitud || null]);
        
        res.json({ message: `Fichaje de ${tipo} registrado.` });
    } catch (err) {
        console.error("Error al subir a R2 o guardar en DB:", err);
        res.status(500).json({ message: 'Error al procesar el fichaje.' });
    }
});

app.get('/api/estado', authenticateToken, async (req, res) => {
    const usuario_id = req.user.id;
    const sql = `SELECT tipo FROM registros WHERE usuario_id = $1 AND fecha_hora::date = CURRENT_DATE ORDER BY fecha_hora DESC LIMIT 1`;
    try {
        const result = await db.query(sql, [usuario_id]);
        const ultimoEstado = result.rows.length > 0 ? result.rows[0].tipo : 'salida';
        res.json({ estado: ultimoEstado });
    } catch (err) { res.status(500).json({ message: 'Error al consultar el estado.' }); }
});

// ... (El resto de rutas de admin, usuarios, informes, etc. que no están relacionadas con vacaciones se mantienen igual. Las incluyo por completitud)
app.get('/api/mis-registros', authenticateToken, async (req, res) => {
    const usuarioId = req.user.id;
    const { anio, mes } = req.query;
    if (!anio || !mes) return res.status(400).json({ message: 'Año y mes requeridos.' });
    try {
        const sql = `SELECT fecha_hora, tipo, es_modificado, motivo_modificacion, fecha_hora_original FROM registros WHERE usuario_id = $1 AND date_trunc('month', fecha_hora) = make_date($2, $3, 1) ORDER BY fecha_hora ASC`;
        const result = await db.query(sql, [usuarioId, anio, mes]);
        res.json(result.rows);
    } catch (err) { res.status(500).json({ message: "Error del servidor." }); }
});
app.get('/api/informe', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    const { fecha } = req.query;
    if (!fecha) return res.status(400).json({ message: 'Fecha requerida.' });
    const sql = `
        SELECT r.id, u.nombre, r.fecha_hora, r.tipo, r.foto_path, r.es_modificado, 
               r.fecha_hora_original, r.motivo_modificacion, r.latitud, r.longitud 
        FROM registros r 
        JOIN usuarios u ON r.usuario_id = u.id 
        WHERE r.fecha_hora::date = $1 
        ORDER BY u.nombre, r.fecha_hora
    `;
    try {
        const result = await db.query(sql, [fecha]);
        res.json(result.rows);
    } catch (err) { res.status(500).json({ message: 'Error al obtener informe.' }); }
});

// Empleados que NO ficharon en los últimos N días laborables (L-V), excluyendo
// a quienes ese día estaban de vacaciones o de falta (ausencias sin justificar).
app.get('/api/no-fichados', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    const diasNum = Math.min(Math.max(parseInt(req.query.dias, 10) || 7, 1), 60);
    const hoy = DateTime.now().setZone('Europe/Madrid').startOf('day');
    const inicio = hoy.minus({ days: diasNum }).toISODate(); // desde N días atrás
    const fin = hoy.minus({ days: 1 }).toISODate();          // hasta ayer
    const depto = req.query.departamento;
    try {
        // Empleados (opcionalmente de un departamento)
        const paramsEmp = [];
        let filtroDepto = '';
        if (depto && depto !== 'todos') { paramsEmp.push(depto); filtroDepto = ' AND departamento = $1'; }
        const { rows: empleados } = await db.query(
            `SELECT id, nombre, to_char(fecha_contratacion, 'YYYY-MM-DD') AS fecha_contratacion
             FROM usuarios WHERE rol = 'empleado'${filtroDepto}`, paramsEmp);
        if (empleados.length === 0) return res.json([]);
        const ids = empleados.map(e => e.id);

        // Fichajes del periodo para esos empleados, en orden cronológico
        const { rows: registros } = await db.query(
            `SELECT usuario_id, to_char(fecha_hora::date, 'YYYY-MM-DD') AS dia, tipo
             FROM registros WHERE usuario_id = ANY($1) AND fecha_hora::date BETWEEN $2 AND $3
             ORDER BY usuario_id, fecha_hora`, [ids, inicio, fin]);
        const porClave = {}; // "uid|dia" -> [tipos en orden]
        for (const r of registros) {
            const k = `${r.usuario_id}|${r.dia}`;
            (porClave[k] = porClave[k] || []).push(r.tipo);
        }

        // Días cubiertos por vacaciones/faltas: set de "uid|fecha"
        const cubiertos = new Set();
        const marcarRango = (uid, ini, finR) => {
            let d = DateTime.fromISO(ini < inicio ? inicio : ini);
            const hasta = DateTime.fromISO(finR > fin ? fin : finR);
            while (d <= hasta) { cubiertos.add(`${uid}|${d.toISODate()}`); d = d.plus({ days: 1 }); }
        };
        const { rows: vacs } = await db.query(
            `SELECT usuario_id, to_char(fecha_inicio,'YYYY-MM-DD') AS ini, to_char(fecha_fin,'YYYY-MM-DD') AS fin
             FROM vacaciones WHERE estado='aprobada' AND usuario_id = ANY($1) AND fecha_inicio <= $3 AND fecha_fin >= $2`,
            [ids, inicio, fin]);
        vacs.forEach(v => marcarRango(v.usuario_id, v.ini, v.fin));
        const { rows: fal } = await db.query(
            `SELECT usuario_id, to_char(fecha_inicio,'YYYY-MM-DD') AS ini, to_char(fecha_fin,'YYYY-MM-DD') AS fin
             FROM faltas WHERE usuario_id = ANY($1) AND fecha_inicio <= $3 AND fecha_fin >= $2`,
            [ids, inicio, fin]);
        fal.forEach(f => marcarRango(f.usuario_id, f.ini, f.fin));

        // Días festivos del periodo (se saltan: ese día nadie cuenta como "sin fichar")
        const { rows: fests } = await db.query(
            `SELECT to_char(fecha,'YYYY-MM-DD') AS fecha FROM festivos WHERE fecha BETWEEN $1 AND $2`,
            [inicio, fin]);
        const festivos = new Set(fests.map(f => f.fecha));

        // Días laborables del periodo (sin festivos), más reciente primero
        const dias = [];
        for (let d = DateTime.fromISO(fin); d >= DateTime.fromISO(inicio); d = d.minus({ days: 1 })) {
            const iso = d.toISODate();
            if (d.weekday <= 5 && !festivos.has(iso)) dias.push(iso);
        }

        const resultado = [];
        for (const dia of dias) {
            const items = [];
            for (const emp of empleados) {
                if (emp.fecha_contratacion && dia < emp.fecha_contratacion) continue; // aún no trabajaba
                if (cubiertos.has(`${emp.id}|${dia}`)) continue;                       // vacaciones/falta
                const tipos = porClave[`${emp.id}|${dia}`];
                if (!tipos) { items.push({ nombre: emp.nombre, motivo: 'No fichó' }); continue; }
                // Emparejar entradas/salidas del día
                let open = false, faltaSalida = false, faltaEntrada = false;
                for (const t of tipos) {
                    if (t === 'entrada') { if (open) faltaSalida = true; open = true; }
                    else if (t === 'salida') { if (!open) faltaEntrada = true; else open = false; }
                }
                if (open) faltaSalida = true;
                if (faltaSalida && faltaEntrada) items.push({ nombre: emp.nombre, motivo: 'Falta entrada y salida' });
                else if (faltaSalida) items.push({ nombre: emp.nombre, motivo: 'Falta la salida' });
                else if (faltaEntrada) items.push({ nombre: emp.nombre, motivo: 'Falta la entrada' });
            }
            if (items.length) resultado.push({ fecha: dia, items });
        }
        res.json(resultado);
    } catch (err) {
        console.error("Error en no-fichados:", err);
        res.status(500).json({ message: 'Error al obtener los no fichados.' });
    }
});

// --- GESTIÓN DE DÍAS FESTIVOS ---
app.get('/api/festivos', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    try {
        const { rows } = await db.query(
            "SELECT id, to_char(fecha,'YYYY-MM-DD') AS fecha, descripcion FROM festivos ORDER BY fecha DESC");
        res.json(rows);
    } catch (err) {
        console.error("Error al obtener festivos:", err);
        res.status(500).json({ message: 'Error al obtener los festivos.' });
    }
});

app.post('/api/festivos', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    const { fecha, descripcion } = req.body;
    if (!fecha) return res.status(400).json({ message: 'La fecha es obligatoria.' });
    try {
        await db.query(
            'INSERT INTO festivos (fecha, descripcion) VALUES ($1, $2) ON CONFLICT (fecha) DO UPDATE SET descripcion = EXCLUDED.descripcion',
            [fecha, (descripcion || '').trim() || null]);
        res.status(201).json({ message: 'Festivo guardado correctamente.' });
    } catch (err) {
        console.error("Error al guardar festivo:", err);
        res.status(500).json({ message: 'Error al guardar el festivo.' });
    }
});

app.delete('/api/festivos/:id', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    try {
        const result = await db.query('DELETE FROM festivos WHERE id = $1', [req.params.id]);
        if (result.rowCount === 0) return res.status(404).json({ message: 'Festivo no encontrado.' });
        res.json({ message: 'Festivo eliminado correctamente.' });
    } catch (err) {
        console.error("Error al eliminar festivo:", err);
        res.status(500).json({ message: 'Error al eliminar el festivo.' });
    }
});
// --- NOVEDAD: RUTA DE USUARIOS ACTUALIZADA CON LÓGICA DE DEPARTAMENTOS ---

app.get('/api/usuarios', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin' && req.user.rol !== 'gestor_vacaciones') {
        return res.sendStatus(403);
    }
    
    try {
        let sql = `SELECT u.id, u.nombre, u.usuario, u.rol, u.dias_vacaciones_anuales,
                          COALESCE((SELECT SUM(a.dias) FROM ajustes_dias a WHERE a.usuario_id = u.id), 0)::int AS dias_compensatorios,
                          u.fecha_contratacion, u.departamento
                   FROM usuarios u`;
        const params = [];

        // Lógica de permisos para gestores de vacaciones específicos
        if (req.user.rol === 'gestor_vacaciones') {
            // --- LÍNEA CORREGIDA: Usamos req.user.usuario en lugar de req.user.nombre ---
            if (req.user.usuario === 'vacaciones_comerciales') {
                sql += " WHERE departamento = 'comercial' AND rol = 'empleado'";
            } else if (req.user.usuario === 'vacaciones_almacen') {
                // --- LÍNEA CORREGIDA: Usamos req.user.usuario en lugar de req.user.nombre ---
                sql += " WHERE departamento = 'almacén' AND rol = 'empleado'";
            }
            // Si se crea otro gestor_vacaciones genérico, verá a todos los empleados
            else {
                 sql += " WHERE rol = 'empleado'";
            }
        }

        sql += " ORDER BY nombre";

        const result = await db.query(sql, params);
        res.json(result.rows);
    } catch(err) { 
        console.error("Error al obtener usuarios:", err);
        res.status(500).json({ message: "Error al obtener usuarios." }); 
    }
});

// Añade un ajuste de días al historial (delta: +1 festivo trabajado, -1 corrección...).
app.post('/api/usuarios/:id/ajustes-dias', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin' && req.user.rol !== 'gestor_vacaciones') return res.sendStatus(403);
    const { id } = req.params;
    const { dias, motivo } = req.body;
    if (!Number.isInteger(dias) || dias === 0) return res.status(400).json({ message: 'Los días deben ser un entero distinto de 0 (ej: 1 o -1).' });
    if (!motivo || !motivo.trim()) return res.status(400).json({ message: 'El motivo es obligatorio.' });
    try {
        const u = await db.query('SELECT 1 FROM usuarios WHERE id = $1', [id]);
        if (u.rowCount === 0) return res.status(404).json({ message: 'Usuario no encontrado.' });
        await db.query(
            'INSERT INTO ajustes_dias (usuario_id, dias, motivo, admin_id) VALUES ($1, $2, $3, $4)',
            [id, dias, motivo.trim(), req.user.id]
        );
        const { rows } = await db.query('SELECT COALESCE(SUM(dias), 0)::int AS total FROM ajustes_dias WHERE usuario_id = $1', [id]);
        res.status(201).json({ message: `Ajuste registrado (${dias > 0 ? '+' : ''}${dias}). Saldo compensatorio: ${rows[0].total} días.`, total: rows[0].total });
    } catch (err) {
        console.error('Error al registrar ajuste de días:', err);
        res.status(500).json({ message: 'Error al registrar el ajuste.' });
    }
});

// Historial de ajustes de un trabajador + saldo actual.
app.get('/api/usuarios/:id/ajustes-dias', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin' && req.user.rol !== 'gestor_vacaciones') return res.sendStatus(403);
    const { id } = req.params;
    try {
        const { rows } = await db.query(
            `SELECT a.id, a.dias, a.motivo, a.fecha, u.nombre AS admin_nombre
             FROM ajustes_dias a LEFT JOIN usuarios u ON u.id = a.admin_id
             WHERE a.usuario_id = $1 ORDER BY a.fecha DESC`, [id]);
        const total = rows.reduce((s, r) => s + r.dias, 0);
        res.json({ total, ajustes: rows });
    } catch (err) {
        console.error('Error al obtener historial de ajustes:', err);
        res.status(500).json({ message: 'Error al obtener el historial.' });
    }
});

// Edita un ajuste ya registrado (días y/o motivo).
app.put('/api/ajustes-dias/:ajusteId', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin' && req.user.rol !== 'gestor_vacaciones') return res.sendStatus(403);
    const { dias, motivo } = req.body;
    if (!Number.isInteger(dias) || dias === 0) return res.status(400).json({ message: 'Los días deben ser un entero distinto de 0 (ej: 1 o -1).' });
    if (!motivo || !motivo.trim()) return res.status(400).json({ message: 'El motivo es obligatorio.' });
    try {
        const result = await db.query(
            'UPDATE ajustes_dias SET dias = $1, motivo = $2 WHERE id = $3',
            [dias, motivo.trim(), req.params.ajusteId]
        );
        if (result.rowCount === 0) return res.status(404).json({ message: 'Ajuste no encontrado.' });
        res.json({ message: 'Ajuste actualizado.' });
    } catch (err) {
        console.error('Error al editar ajuste de días:', err);
        res.status(500).json({ message: 'Error al editar el ajuste.' });
    }
});

// Borra un ajuste del historial (corrige un error de registro).
app.delete('/api/ajustes-dias/:ajusteId', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin' && req.user.rol !== 'gestor_vacaciones') return res.sendStatus(403);
    try {
        const result = await db.query('DELETE FROM ajustes_dias WHERE id = $1', [req.params.ajusteId]);
        if (result.rowCount === 0) return res.status(404).json({ message: 'Ajuste no encontrado.' });
        res.json({ message: 'Ajuste eliminado.' });
    } catch (err) { res.status(500).json({ message: 'Error al eliminar el ajuste.' }); }
});

// --- NOVEDAD: RUTA PARA ACTUALIZAR EL DEPARTAMENTO DE UN USUARIO ---
app.put('/api/usuarios/:id/departamento', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    
    const { id } = req.params;
    const { departamento } = req.body;

    if (!['comercial', 'almacén', 'oficina'].includes(departamento)) {
        return res.status(400).json({ message: 'Departamento no válido.' });
    }

    try {
        const result = await db.query('UPDATE usuarios SET departamento = $1 WHERE id = $2', [departamento, id]);
        if (result.rowCount === 0) {
            return res.status(404).json({ message: 'Usuario no encontrado.' });
        }
        res.json({ message: 'Departamento actualizado correctamente.' });
    } catch (err) {
        console.error("Error al actualizar departamento:", err);
        res.status(500).json({ message: 'Error del servidor.' });
    }
});

app.put('/api/usuarios/:id/fecha-contratacion', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    const { fechaContratacion } = req.body;
    if (!fechaContratacion || !/^\d{4}-\d{2}-\d{2}$/.test(fechaContratacion)) {
        return res.status(400).json({ message: 'Fecha no válida.' });
    }
    try {
        const result = await db.query('UPDATE usuarios SET fecha_contratacion = $1 WHERE id = $2', [fechaContratacion, req.params.id]);
        if (result.rowCount === 0) return res.status(404).json({ message: 'Usuario no encontrado.' });
        res.json({ message: 'Fecha de contratación actualizada. Las vacaciones se recalculan automáticamente.' });
    } catch (err) {
        console.error("Error al actualizar fecha de contratación:", err);
        res.status(500).json({ message: 'Error del servidor.' });
    }
});

// --- NOVEDAD: CREACIÓN DE USUARIO AHORA INCLUYE DEPARTAMENTO ---
app.post('/api/usuarios', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    
    // Añadimos 'departamento' a la desestructuración
    const { nombre, usuario, password, rol, fechaContratacion, departamento } = req.body;

    if (!nombre || !usuario || !password || !rol || !fechaContratacion) {
        return res.status(400).json({ message: 'Faltan datos obligatorios.' });
    }
    // Si es empleado, el departamento es obligatorio
    if (rol === 'empleado' && !departamento) {
        return res.status(400).json({ message: 'El departamento es obligatorio para los empleados.' });
    }

    try {
        const hash = await bcrypt.hash(password, 10);
        const result = await db.query(
            'INSERT INTO usuarios (nombre, usuario, password, rol, fecha_contratacion, departamento) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id', 
            // Añadimos 'departamento' a la inserción
            [nombre, usuario, hash, rol, fechaContratacion, departamento]
        );
        res.status(201).json({ message: `Usuario '${nombre}' creado.`, id: result.rows[0].id });
    } catch (err) {
        if (err.code === '23505') return res.status(409).json({ message: 'El nombre de usuario ya existe.' });
        console.error(err);
        res.status(500).json({ message: 'Error al crear el usuario.' });
    }
});

app.put('/api/usuarios/:id/password', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    const { password } = req.body;
    if (!password) return res.status(400).json({ message: 'Falta la contraseña.' });
    try {
        const hash = await bcrypt.hash(password, 10);
        const result = await db.query('UPDATE usuarios SET password = $1 WHERE id = $2', [hash, req.params.id]);
        if (result.rowCount === 0) return res.status(404).json({ message: 'Usuario no encontrado.' });
        res.json({ message: 'Contraseña actualizada.' });
    } catch(err) { res.status(500).json({ message: 'Error al actualizar.' }); }
});
app.delete('/api/usuarios/:id', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    if (parseInt(req.params.id, 10) === req.user.id) return res.status(400).json({ message: 'No puedes eliminarte a ti mismo.' });
    try {
        const result = await db.query('DELETE FROM usuarios WHERE id = $1', [req.params.id]);
        if (result.rowCount === 0) return res.status(404).json({ message: 'Usuario no encontrado.' });
        res.json({ message: 'Usuario eliminado.' });
    } catch(err) { res.status(500).json({ message: 'Error al eliminar.' }); }
});
app.put('/api/registros/:id', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    const { nuevaFechaHora, motivo } = req.body;
    const timeZone = 'Europe/Madrid';
    const fechaCorregida = DateTime.fromISO(nuevaFechaHora, { zone: timeZone }).toJSDate();
    try {
         const registroOriginal = await db.query('SELECT fecha_hora FROM registros WHERE id = $1', [req.params.id]);
        if (registroOriginal.rows.length === 0) return res.status(404).json({ message: 'Registro no encontrado.' });
        
        const sql = `UPDATE registros SET fecha_hora = $1, es_modificado = TRUE, fecha_hora_original = $2, modificado_por_admin_id = $3, fecha_modificacion = $4, motivo_modificacion = $5 WHERE id = $6`;
        // Usamos la fecha corregida en la consulta
        await db.query(sql, [fechaCorregida, registroOriginal.rows[0].fecha_hora, req.user.id, new Date(), motivo, req.params.id]);
        
        res.json({ message: 'Registro actualizado.' });
    } catch(err) { console.error("Error al actualizar registro:", err); // Añadido para mejor depuración
        res.status(500).json({ message: 'Error al actualizar registro.' });  }
});
app.delete('/api/registros/:id', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    try {
        const result = await db.query('DELETE FROM registros WHERE id = $1', [req.params.id]);
        if (result.rowCount === 0) return res.status(404).json({ message: 'Registro no encontrado.' });
        res.json({ message: 'Registro eliminado.' });
    } catch(err) { res.status(500).json({ message: 'Error al eliminar registro.' }); }
});
app.post('/api/fichaje-manual', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    const { usuarioId, fechaHora, tipo, motivo } = req.body;

    // --- INICIO DE LA CORRECCIÓN ---
    const timeZone = 'Europe/Madrid';
    // Hacemos lo mismo que en la edición: interpretamos la fecha como hora de Madrid.
    const fechaCorregida = DateTime.fromISO(fechaHora, { zone: timeZone }).toJSDate();
    // --- FIN DE LA CORRECCIÓN ---

    const sql = `INSERT INTO registros (usuario_id, fecha_hora, tipo, foto_path, es_modificado, fecha_hora_original, modificado_por_admin_id, fecha_modificacion, motivo_modificacion) VALUES ($1, $2, $3, $4, TRUE, NULL, $5, $6, $7)`;
    try {
        // Usamos la fecha corregida
        await db.query(sql, [usuarioId, fechaCorregida, tipo, null, req.user.id, new Date(), `Creación manual: ${motivo}`]);
        res.status(201).json({ message: 'Fichaje manual creado.' });
    } catch(err) { 
        console.error("Error al crear fichaje manual:", err); // Añadido para mejor depuración
        res.status(500).json({ message: 'Error al crear fichaje manual.' }); 
    }
});
// REEMPLAZA ESTA RUTA EN TU server.js
app.get('/api/informe-mensual', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    const { anio, mes, usuarioId } = req.query;

    // --- INICIO DE LA NUEVA LÓGICA DE FECHAS ---
    const anioNum = parseInt(anio, 10);
    const mesNum = parseInt(mes, 10);
    const timeZone = 'Europe/Madrid';

    // La fecha de fin es el día 20 del mes seleccionado, al final del día.
    const fechaFin = DateTime.fromObject({ year: anioNum, month: mesNum, day: 20 }, { zone: timeZone }).endOf('day');
    
    // La fecha de inicio es el día 21 del mes ANTERIOR, al principio del día.
    // Luxon maneja el cambio de año automáticamente (ej: si mes es Enero, .minus({ months: 1 }) dará Diciembre del año anterior).
    const fechaInicio = DateTime.fromObject({ year: anioNum, month: mesNum, day: 21 }, { zone: timeZone })
                                .minus({ months: 1 })
                                .startOf('day');
    // --- FIN DE LA NUEVA LÓGICA DE FECHAS ---

    // Modificamos la consulta SQL para usar el rango de fechas calculado
    const sql = `
        SELECT fecha_hora, tipo 
        FROM registros 
        WHERE usuario_id = $1 
          AND fecha_hora >= $2 
          AND fecha_hora <= $3 
        ORDER BY fecha_hora ASC
    `;
    try {
        // Pasamos las fechas de inicio y fin como parámetros
        const { rows: registros } = await db.query(sql, [usuarioId, fechaInicio.toJSDate(), fechaFin.toJSDate()]);

        const { segundosPorDia, incidencias } = procesarFichajes(registros);

        const informe = { resumenSemanas: {}, totalHorasMesSegundos: 0, totalHorasExtraMesSegundos: 0, incidencias };

        for (const dia in segundosPorDia) {
            const segundosDelDia = segundosPorDia[dia];
            informe.totalHorasMesSegundos += segundosDelDia;
            
            const numSemana = DateTime.fromISO(dia).weekNumber;
            if (!informe.resumenSemanas[numSemana]) {
                informe.resumenSemanas[numSemana] = { totalSegundos: 0, horasExtraSegundos: 0 };
            }
            informe.resumenSemanas[numSemana].totalSegundos += segundosDelDia;
        }

        const umbralSemanalSegundos = 40 * 3600;
        for (const semana in informe.resumenSemanas) {
            const totalSemana = informe.resumenSemanas[semana].totalSegundos;
            if (totalSemana > umbralSemanalSegundos) {
                const extra = totalSemana - umbralSemanalSegundos;
                informe.resumenSemanas[semana].horasExtraSegundos = extra;
                informe.totalHorasExtraMesSegundos += extra;
            }
        }

        res.json(informe);
    } catch (err) {
        console.error("Error en informe mensual:", err);
        res.status(500).json({ message: 'Error en informe mensual.' });
    }
});

// Horas totales trabajadas por mes natural (1 al último día) de un trabajador en un año
app.get('/api/horas-mensuales', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    const anio = parseInt(req.query.anio, 10) || new Date().getFullYear();
    const usuarioId = req.query.usuarioId;
    if (!usuarioId) return res.status(400).json({ message: 'Falta el trabajador.' });
    try {
        const { rows } = await db.query(
            `SELECT fecha_hora, tipo FROM registros
             WHERE usuario_id = $1 AND EXTRACT(YEAR FROM fecha_hora) = $2
             ORDER BY fecha_hora ASC`, [usuarioId, anio]);
        const { segundosPorDia, incidencias } = procesarFichajes(rows);
        const meses = Array(12).fill(0); // segundos por mes (0 = enero)
        for (const dia in segundosPorDia) {
            const m = parseInt(dia.slice(5, 7), 10) - 1;
            meses[m] += segundosPorDia[dia];
        }
        const totalAnual = meses.reduce((t, s) => t + s, 0);
        res.json({ anio, meses, totalAnual, incidencias: incidencias.length });
    } catch (err) {
        console.error("Error en horas mensuales:", err);
        res.status(500).json({ message: 'Error al calcular las horas mensuales.' });
    }
});

// Resumen de días de vacaciones pendientes por consumir (por trabajador, de un año)
app.get('/api/dias-pendientes-vacaciones', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    const anio = parseInt(req.query.anio, 10) || new Date().getFullYear();
    try {
        const { rows: empleados } = await db.query(
            "SELECT id, nombre FROM usuarios WHERE rol = 'empleado' ORDER BY nombre");
        const trabajadores = [];
        for (const emp of empleados) {
            const total = await calcularBalance(emp.id, anio);
            const { rows: vacs } = await db.query(
                "SELECT fecha_inicio, fecha_fin FROM vacaciones WHERE usuario_id = $1 AND estado = 'aprobada' AND EXTRACT(YEAR FROM fecha_inicio) = $2",
                [emp.id, anio]);
            let cogidos = 0;
            vacs.forEach(v => {
                cogidos += calcularDiasLaborables(v.fecha_inicio.toISOString().split('T')[0], v.fecha_fin.toISOString().split('T')[0]);
            });
            const totalEntero = Math.floor(total); // sin decimales (13,5 -> 13)
            trabajadores.push({
                nombre: emp.nombre,
                total: totalEntero,
                cogidos,
                pendientes: totalEntero - cogidos,
            });
        }
        res.json({ anio, trabajadores });
    } catch (err) {
        console.error("Error en días pendientes:", err);
        res.status(500).json({ message: 'Error al calcular los días pendientes.' });
    }
});

// Traslada los días pendientes de un año al saldo del año siguiente (y posteriores)
app.post('/api/arrastrar-vacaciones', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    const anio = parseInt(req.body.anio, 10);
    if (!anio) return res.status(400).json({ message: 'Falta el año.' });
    try {
        const { rows: empleados } = await db.query("SELECT id FROM usuarios WHERE rol = 'empleado'");
        let trasladados = 0;
        for (const emp of empleados) {
            const total = await calcularBalance(emp.id, anio);
            const { rows: vacs } = await db.query(
                "SELECT fecha_inicio, fecha_fin FROM vacaciones WHERE usuario_id = $1 AND estado = 'aprobada' AND EXTRACT(YEAR FROM fecha_inicio) = $2",
                [emp.id, anio]);
            let cogidos = 0;
            vacs.forEach(v => {
                cogidos += calcularDiasLaborables(v.fecha_inicio.toISOString().split('T')[0], v.fecha_fin.toISOString().split('T')[0]);
            });
            const pendientes = parseFloat((total - cogidos).toFixed(1));
            if (pendientes > 0) {
                // anio_origen = anio: solo cuenta para años > anio, nunca para el propio año (no duplica)
                await db.query(
                    `INSERT INTO vacaciones_arrastre (usuario_id, anio_origen, dias) VALUES ($1, $2, $3)
                     ON CONFLICT (usuario_id, anio_origen) DO UPDATE SET dias = EXCLUDED.dias, fecha = CURRENT_TIMESTAMP`,
                    [emp.id, anio, pendientes]);
                trasladados++;
            } else {
                // Si ya no quedan pendientes, elimina un arrastre previo de ese año
                await db.query('DELETE FROM vacaciones_arrastre WHERE usuario_id = $1 AND anio_origen = $2', [emp.id, anio]);
            }
        }
        res.json({ message: `Trasladados los días pendientes de ${anio} al saldo de ${anio + 1} (${trasladados} trabajador/es).` });
    } catch (err) {
        console.error("Error al arrastrar vacaciones:", err);
        res.status(500).json({ message: 'Error al trasladar los días pendientes.' });
    }
});


// REEMPLAZA TAMBIÉN LA RUTA DE EXPORTACIÓN CON LA MISMA LÓGICA MEJORADA
app.get('/api/exportar-csv', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    const { anio, mes, usuarioId } = req.query;
    const timeZone = 'Europe/Madrid';

    // --- INICIO DE LA NUEVA LÓGICA DE FECHAS (idéntica a la anterior) ---
    const anioNum = parseInt(anio, 10);
    const mesNum = parseInt(mes, 10);

    const fechaFin = DateTime.fromObject({ year: anioNum, month: mesNum, day: 20 }, { zone: timeZone }).endOf('day');
    const fechaInicio = DateTime.fromObject({ year: anioNum, month: mesNum, day: 21 }, { zone: timeZone })
                                .minus({ months: 1 })
                                .startOf('day');
    // --- FIN DE LA NUEVA LÓGICA DE FECHAS ---
    
    // Modificamos la consulta SQL para usar el rango de fechas
    const sql = `
        SELECT u.nombre, r.fecha_hora, r.tipo 
        FROM registros r 
        JOIN usuarios u ON r.usuario_id = u.id 
        WHERE r.usuario_id = $1 
          AND r.fecha_hora >= $2 
          AND r.fecha_hora <= $3 
        ORDER BY r.fecha_hora ASC
    `;
    
    try {
        const { rows: data } = await db.query(sql, [usuarioId, fechaInicio.toJSDate(), fechaFin.toJSDate()]);

        // Nombre del trabajador (puede no haber fichajes si solo hubo vacaciones)
        const resNombre = await db.query('SELECT nombre FROM usuarios WHERE id = $1', [usuarioId]);
        const nombre = (data[0] && data[0].nombre) || (resNombre.rows[0] && resNombre.rows[0].nombre) || 'Trabajador';

        // Segundos trabajados por día e incidencias (fichajes incompletos / cruzan medianoche)
        const { segundosPorDia, incidencias } = procesarFichajes(data);

        // Agrupar por semana ISO. Clave año-semana para ordenar bien en cambios de año.
        const HORAS_DIA_SEGUNDOS = 8 * 3600; // jornada de referencia por día laborable
        const semanas = {}; // clave -> { num, totalSegundos }
        for (const dia in segundosPorDia) {
            const dt = DateTime.fromISO(dia);
            const clave = `${dt.weekYear}-${String(dt.weekNumber).padStart(2, '0')}`;
            if (!semanas[clave]) semanas[clave] = { num: dt.weekNumber, totalSegundos: 0 };
            semanas[clave].totalSegundos += segundosPorDia[dia];
        }

        // Semanas cubiertas por vacaciones aprobadas dentro del periodo
        const { rows: vacaciones } = await db.query(
            "SELECT fecha_inicio, fecha_fin FROM vacaciones WHERE usuario_id = $1 AND estado = 'aprobada' AND fecha_inicio <= $2 AND fecha_fin >= $3",
            [usuarioId, fechaFin.toISODate(), fechaInicio.toISODate()]
        );
        const semanasVacaciones = {}; // clave -> num
        const diasVacacion = new Set(); // fechas ISO cubiertas por vacaciones dentro del periodo
        const iniPeriodo = fechaInicio.toISODate(), finPeriodo = fechaFin.toISODate();
        for (const vac of vacaciones) {
            let d = DateTime.fromISO(vac.fecha_inicio.toISOString().split('T')[0]);
            const fin = DateTime.fromISO(vac.fecha_fin.toISOString().split('T')[0]);
            while (d <= fin) {
                const iso = d.toISODate();
                if (iso >= iniPeriodo && iso <= finPeriodo) {
                    semanasVacaciones[`${d.weekYear}-${String(d.weekNumber).padStart(2, '0')}`] = d.weekNumber;
                    diasVacacion.add(iso);
                }
                d = d.plus({ days: 1 });
            }
        }

        // Días laborables (L-V, sin vacaciones) que caen en el periodo por semana.
        // Así una semana de borde (ej. hasta el jueves) computa sobre 4x8h, no 40h.
        const laborablesSemana = {}; // clave -> nº de días laborables
        for (let d = fechaInicio; d <= fechaFin; d = d.plus({ days: 1 })) {
            if (d.weekday <= 5 && !diasVacacion.has(d.toISODate())) {
                const clave = `${d.weekYear}-${String(d.weekNumber).padStart(2, '0')}`;
                laborablesSemana[clave] = (laborablesSemana[clave] || 0) + 1;
            }
        }

        // "+ 24H 18MIN" / "- 31H 0MIN" / "+ 59MIN"
        const fmtExtra = (seg) => {
            const signo = seg < 0 ? '-' : '+';
            const abs = Math.abs(Math.floor(seg));
            const h = Math.floor(abs / 3600), m = Math.floor((abs % 3600) / 60);
            return h > 0 ? `${signo} ${h}H ${m}MIN` : `${signo} ${m}MIN`;
        };

        // Resumen semanal ordenado cronológicamente
        const claves = Array.from(new Set([...Object.keys(semanas), ...Object.keys(semanasVacaciones)])).sort();
        const lineasResumen = [];
        let totalHorasExtraMesSegundos = 0;
        for (const clave of claves) {
            if (semanas[clave]) {
                const umbral = (laborablesSemana[clave] || 0) * HORAS_DIA_SEGUNDOS;
                const extra = semanas[clave].totalSegundos - umbral;
                if (extra > 0) totalHorasExtraMesSegundos += extra;
                lineasResumen.push(`SEMANA ${semanas[clave].num}: ${fmtExtra(extra)}`);
            } else {
                lineasResumen.push(`SEMANA ${semanasVacaciones[clave]}: VACACIONES`);
            }
        }

        // Cabecera "NOMBRE 21-20 JUN-JUL"
        const meses = ['', 'ENE', 'FEB', 'MAR', 'ABR', 'MAY', 'JUN', 'JUL', 'AGO', 'SEP', 'OCT', 'NOV', 'DIC'];
        const titulo = `${nombre} 21-20 ${meses[fechaInicio.month]}-${meses[fechaFin.month]}`;
        const totH = Math.floor(totalHorasExtraMesSegundos / 3600);
        const totM = Math.floor((totalHorasExtraMesSegundos % 3600) / 60);

        // Montar el CSV: bloque resumen, línea en blanco, y fichajes en crudo
        const escapa = (s) => `"${String(s).replace(/"/g, '""')}"`;
        const filas = [escapa(titulo)];
        for (const l of lineasResumen) filas.push(escapa(l));
        filas.push(escapa(`TOTAL HORAS EXTRA: + ${totH} H ${totM} MIN`));
        if (incidencias.length > 0) {
            filas.push('');
            filas.push(escapa('AVISO - FICHAJES A REVISAR (no computados):'));
            for (const inc of incidencias) {
                filas.push(escapa(`  ${DateTime.fromISO(inc.fecha).toFormat('dd/MM/yyyy')}: ${inc.tipo}`));
            }
        }
        filas.push('');
        filas.push(['Nombre', 'Fecha y Hora (Local)', 'Tipo'].map(escapa).join(','));
        for (const registro of data) {
            const fechaLocal = DateTime.fromJSDate(registro.fecha_hora, { zone: 'utc' }).setZone(timeZone);
            filas.push([registro.nombre, fechaLocal.toFormat('dd/MM/yyyy HH:mm:ss'), registro.tipo].map(escapa).join(','));
        }

        res.header('Content-Type', 'text/csv; charset=utf-8');
        res.attachment(`informe-${anio}-${mes}-usuario-${usuarioId}.csv`);
        res.send('﻿' + filas.join('\r\n')); // BOM para que Excel muestre bien los acentos

    } catch (err) {
        console.error("Error al exportar CSV:", err);
        res.status(500).json({ message: 'Error al exportar.' });
    }
});
app.get('/api/dashboard', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') {
        return res.status(403).json({ message: 'Acceso denegado.' });
    }
    try {
        const hoy = DateTime.local().toISODate();
        const { rows: todosLosEmpleados } = await db.query("SELECT id, nombre FROM usuarios WHERE rol = 'empleado' ORDER BY nombre");
        const { rows: ultimosFichajes } = await db.query(`SELECT DISTINCT ON (usuario_id) usuario_id, tipo FROM registros WHERE fecha_hora::date = $1 ORDER BY usuario_id, fecha_hora DESC`, [hoy]);
        const { rows: ausenciasHoy } = await db.query(`SELECT u.nombre FROM vacaciones v JOIN usuarios u ON v.usuario_id = u.id WHERE $1 BETWEEN v.fecha_inicio AND v.fecha_fin AND v.estado = 'aprobada' AND u.rol = 'empleado'`, [hoy]);
        const { rows: resumenFichajes } = await db.query(`SELECT COUNT(*) AS total_fichajes, COUNT(*) FILTER (WHERE es_modificado = TRUE) AS fichajes_manuales FROM registros WHERE fecha_hora::date = $1`, [hoy]);
        const empleadosFichadosMap = new Map();
        ultimosFichajes.forEach(fichaje => { if (fichaje.tipo === 'entrada') { empleadosFichadosMap.set(fichaje.usuario_id, true); } });
        const empleadosDentro = [];
        const empleadosFuera = [];
        todosLosEmpleados.forEach(empleado => { (empleadosFichadosMap.has(empleado.id)) ? empleadosDentro.push(empleado.nombre) : empleadosFuera.push(empleado.nombre); });
        res.json({ empleadosDentro, empleadosFuera, ausenciasHoy: ausenciasHoy.map(a => a.nombre), resumen: { totalFichajes: resumenFichajes[0]?.total_fichajes || 0, fichajesManuales: resumenFichajes[0]?.fichajes_manuales || 0 } });
    } catch (err) {
        console.error("Error al obtener datos del dashboard:", err);
        res.status(500).json({ message: 'Error del servidor al cargar el dashboard.' });
    }
});


// --- RUTAS PARA GESTIÓN DE JUSTIFICANTES ---
app.post('/api/justificantes', authenticateToken, upload.single('justificante'), async (req, res) => {
    const { fechaInicio, fechaFin, motivo } = req.body;
    const usuario_id = req.user.id;

    if (!req.file) {
        return res.status(400).json({ message: 'El archivo del justificante es obligatorio.' });
    }
    if (!fechaInicio || !fechaFin) {
        return res.status(400).json({ message: 'Las fechas de inicio y fin son obligatorias.' });
    }

    try {
        const fileExtension = path.extname(req.file.originalname);
        const fileName = `${crypto.randomBytes(16).toString('hex')}${fileExtension}`;

        const putCommand = new PutObjectCommand({
            Bucket: process.env.R2_BUCKET_NAME,
            Key: fileName,
            Body: req.file.buffer,
            ContentType: req.file.mimetype
        });
        await s3Client.send(putCommand);
        
        const archivo_path = `${process.env.R2_PUBLIC_URL}/${fileName}`;

        const sql = `
            INSERT INTO justificantes (usuario_id, fecha_inicio, fecha_fin, motivo, archivo_path) 
            VALUES ($1, $2, $3, $4, $5)
        `;
        await db.query(sql, [usuario_id, fechaInicio, fechaFin, motivo, archivo_path]);

        res.status(201).json({ message: 'Justificante subido correctamente.' });
    } catch (err) {
        console.error("Error al subir el justificante:", err);
        res.status(500).json({ message: 'Error del servidor al procesar el justificante.' });
    }
});

// === NUEVA RUTA: OBTENER TODOS LOS JUSTIFICANTES (ADMIN) ===
app.get('/api/justificantes', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') {
        return res.status(403).json({ message: 'Acceso denegado.' });
    }

    try {
        const sql = `
            SELECT j.id, u.nombre AS nombre_empleado, j.fecha_inicio, j.fecha_fin, j.motivo, j.archivo_path, j.fecha_subida
            FROM justificantes j
            JOIN usuarios u ON j.usuario_id = u.id
            ORDER BY j.fecha_subida DESC
        `;
        const { rows } = await db.query(sql);
        res.json(rows);
    } catch (err) {
        console.error("Error al obtener justificantes:", err);
        res.status(500).json({ message: 'Error del servidor.' });
    }
});

// === NUEVA RUTA: EDITAR UN JUSTIFICANTE (ADMIN) ===
app.put('/api/justificantes/:id', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') {
        return res.status(403).json({ message: 'Acceso denegado.' });
    }
    const { id } = req.params;
    const { fechaInicio, fechaFin, motivo } = req.body;
    
    if (!fechaInicio || !fechaFin) {
        return res.status(400).json({ message: 'Las fechas son obligatorias.' });
    }

    try {
        const sql = `
            UPDATE justificantes 
            SET fecha_inicio = $1, fecha_fin = $2, motivo = $3
            WHERE id = $4
        `;
        const result = await db.query(sql, [fechaInicio, fechaFin, motivo, id]);

        if (result.rowCount === 0) {
            return res.status(404).json({ message: 'Justificante no encontrado.' });
        }

        res.json({ message: 'Justificante actualizado correctamente.' });
    } catch (err) {
        console.error("Error al actualizar el justificante:", err);
        res.status(500).json({ message: 'Error del servidor.' });
    }
});

// === NUEVA RUTA: ELIMINAR UN JUSTIFICANTE (ADMIN) ===
app.delete('/api/justificantes/:id', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') {
        return res.status(403).json({ message: 'Acceso denegado.' });
    }
    const { id } = req.params;

    try {
        // 1. Obtener la ruta del archivo para poder borrarlo de R2
        const selectRes = await db.query('SELECT archivo_path FROM justificantes WHERE id = $1', [id]);
        if (selectRes.rowCount === 0) {
            return res.status(404).json({ message: 'Justificante no encontrado.' });
        }
        
        const filePath = selectRes.rows[0].archivo_path;
        if (filePath) {
            const fileName = path.basename(filePath); // Extrae el nombre del archivo de la URL
            const deleteCommand = new DeleteObjectCommand({
                Bucket: process.env.R2_BUCKET_NAME,
                Key: fileName,
            });
            await s3Client.send(deleteCommand); // Eliminar de R2
        }

        // 2. Eliminar el registro de la base de datos
        const deleteRes = await db.query('DELETE FROM justificantes WHERE id = $1', [id]);
        
        if (deleteRes.rowCount === 0) {
            // Esto no debería pasar si el SELECT funcionó, pero es una buena práctica
            return res.status(404).json({ message: 'Justificante no encontrado.' });
        }

        res.json({ message: 'Justificante eliminado correctamente.' });
    } catch (err) {
        console.error("Error al eliminar el justificante:", err);
        res.status(500).json({ message: 'Error del servidor.' });
    }
});


// =================================================================
// RUTAS PARA GESTIÓN DE FALTAS (ausencias que no son vacaciones)
// =================================================================

app.get('/api/faltas', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin' && req.user.rol !== 'gestor_vacaciones') return res.sendStatus(403);
    try {
        const { rows } = await db.query(
            `SELECT f.id, f.fecha_inicio, f.fecha_fin, f.motivo, f.fecha_registro, u.nombre
             FROM faltas f JOIN usuarios u ON f.usuario_id = u.id
             ORDER BY f.fecha_inicio DESC`
        );
        res.json(rows);
    } catch (err) {
        console.error("Error al obtener faltas:", err);
        res.status(500).json({ message: 'Error al obtener las faltas.' });
    }
});

app.post('/api/faltas', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin' && req.user.rol !== 'gestor_vacaciones') return res.status(403).json({ message: 'Acceso denegado.' });
    const { usuarioId, fechaInicio, fechaFin, motivo } = req.body;
    if (!usuarioId || !fechaInicio || !fechaFin || !motivo || !motivo.trim()) {
        return res.status(400).json({ message: 'Faltan datos: trabajador, fechas y motivo son obligatorios.' });
    }
    if (new Date(fechaFin) < new Date(fechaInicio)) {
        return res.status(400).json({ message: 'La fecha de fin no puede ser anterior a la de inicio.' });
    }
    try {
        await db.query(
            'INSERT INTO faltas (usuario_id, fecha_inicio, fecha_fin, motivo) VALUES ($1, $2, $3, $4)',
            [usuarioId, fechaInicio, fechaFin, motivo.trim()]
        );
        res.status(201).json({ message: 'Falta registrada correctamente.' });
    } catch (err) {
        console.error("Error al registrar falta:", err);
        res.status(500).json({ message: 'Error del servidor al registrar la falta.' });
    }
});

app.put('/api/faltas/:id', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin' && req.user.rol !== 'gestor_vacaciones') return res.status(403).json({ message: 'Acceso denegado.' });
    const { fechaInicio, fechaFin, motivo } = req.body;
    if (!fechaInicio || !fechaFin || !motivo || !motivo.trim()) {
        return res.status(400).json({ message: 'Fechas y motivo son obligatorios.' });
    }
    if (new Date(fechaFin) < new Date(fechaInicio)) {
        return res.status(400).json({ message: 'La fecha de fin no puede ser anterior a la de inicio.' });
    }
    try {
        const result = await db.query(
            'UPDATE faltas SET fecha_inicio = $1, fecha_fin = $2, motivo = $3 WHERE id = $4',
            [fechaInicio, fechaFin, motivo.trim(), req.params.id]
        );
        if (result.rowCount === 0) return res.status(404).json({ message: 'Falta no encontrada.' });
        res.json({ message: 'Falta actualizada correctamente.' });
    } catch (err) {
        console.error("Error al actualizar falta:", err);
        res.status(500).json({ message: 'Error al actualizar la falta.' });
    }
});

app.delete('/api/faltas/:id', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin' && req.user.rol !== 'gestor_vacaciones') return res.sendStatus(403);
    try {
        const result = await db.query('DELETE FROM faltas WHERE id = $1', [req.params.id]);
        if (result.rowCount === 0) return res.status(404).json({ message: 'Falta no encontrada.' });
        res.json({ message: 'Falta eliminada correctamente.' });
    } catch (err) {
        console.error("Error al eliminar falta:", err);
        res.status(500).json({ message: 'Error al eliminar la falta.' });
    }
});

// =================================================================
// RUTAS PARA GESTIÓN DE VACACIONES (MODIFICADAS)
// =================================================================

app.get('/api/vacaciones', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin' && req.user.rol !== 'gestor_vacaciones') {
        return res.sendStatus(403);
    }

    try {
        // Base de la consulta SQL
        let sql = `
            SELECT v.id, v.fecha_inicio, v.fecha_fin, v.comentarios, u.nombre
            FROM vacaciones v
            JOIN usuarios u ON v.usuario_id = u.id 
            WHERE v.estado = 'aprobada'
        `;
        const params = [];

        // Lógica de filtrado por departamento para gestores específicos
        if (req.user.rol === 'gestor_vacaciones') {
            // Usamos el 'usuario' del token, que es único y fiable
            if (req.user.usuario === 'vacaciones_comerciales') {
                sql += ` AND u.departamento = $1`;
                params.push('comercial');
            } else if (req.user.usuario === 'vacaciones_almacen') {
                sql += ` AND u.departamento = $1`;
                params.push('almacén');
            }
            // NOTA: Un gestor de vacaciones genérico (si lo creas) vería a todos.
        }
        // El rol 'admin' no necesita filtro, por lo que recibe la consulta base.

        const { rows } = await db.query(sql, params);
        res.json(rows);

    } catch (err) {
        console.error("Error al obtener vacaciones:", err);
        res.status(500).json({ message: 'Error al obtener vacaciones.' });
    }
});

// MODIFICADO: (ADMIN/GESTOR) Asigna vacaciones y valida saldo
app.post('/api/vacaciones', authenticateToken, async (req, res) => {
    // Solo admin y gestor pueden asignar vacaciones directamente
    if (req.user.rol !== 'admin' && req.user.rol !== 'gestor_vacaciones') {
        return res.status(403).json({ message: 'Acceso denegado.' });
    }

    const { usuarioId, fechaInicio, fechaFin, comentarios } = req.body;

    // Validación de datos
    if (!usuarioId || !fechaInicio || !fechaFin) {
        return res.status(400).json({ message: 'Faltan datos para asignar las vacaciones.' });
    }
    if (new Date(fechaFin) < new Date(fechaInicio)) {
        return res.status(400).json({ message: 'La fecha de fin no puede ser anterior a la fecha de inicio.' });
    }

    try {
        const sql = `
            INSERT INTO vacaciones (usuario_id, fecha_inicio, fecha_fin, estado, comentarios)
            VALUES ($1, $2, $3, 'aprobada', $4)
        `;
        // Como un admin las asigna, se aprueban directamente.
        await db.query(sql, [usuarioId, fechaInicio, fechaFin, comentarios || null]);
        
        res.status(201).json({ message: 'Vacaciones asignadas correctamente.' });
    } catch (err) {
        console.error("Error al asignar vacaciones:", err);
        res.status(500).json({ message: 'Error del servidor al intentar asignar las vacaciones.' });
    }
});


// MODIFICADO: Calcula el balance de vacaciones de un usuario usando días laborables
app.get('/api/usuarios/:id/vacaciones-restantes', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin' && req.user.rol !== 'gestor_vacaciones') return res.sendStatus(403);
    const { id } = req.params;
    // El saldo depende del año de las vacaciones que se asignan (por defecto, el año actual)
    const anioActual = parseInt(req.query.anio, 10) || new Date().getFullYear();
    try {
        const diasTotales = await calcularBalance(id, anioActual);
        const sqlVacaciones = `SELECT fecha_inicio, fecha_fin FROM vacaciones WHERE usuario_id = $1 AND estado = 'aprobada' AND EXTRACT(YEAR FROM fecha_inicio) = $2`;
        const resVacaciones = await db.query(sqlVacaciones, [id, anioActual]);
        let diasGastados = 0;
        resVacaciones.rows.forEach(vac => {
            diasGastados += calcularDiasLaborables(vac.fecha_inicio.toISOString().split('T')[0], vac.fecha_fin.toISOString().split('T')[0]);
        });
        const diasRestantes = diasTotales - diasGastados;
        res.json({ diasTotales: parseFloat(diasTotales.toFixed(2)), diasGastados, diasRestantes: parseFloat(diasRestantes.toFixed(2)) });
    } catch (err) { res.status(500).json({ message: 'Error al calcular días restantes: ' + err.message }); }
});

// Datos para el "Registro de vacaciones del trabajador" (uno por empleado, para firmar)
app.get('/api/registro-vacaciones', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    const anio = parseInt(req.query.anio, 10) || new Date().getFullYear();
    const usuarioId = req.query.usuarioId;
    try {
        const paramsEmp = usuarioId ? [usuarioId] : [];
        const filtroUsuario = usuarioId ? ' AND id = $1' : '';
        const { rows: empleados } = await db.query(
            `SELECT id, nombre FROM usuarios WHERE rol = 'empleado'${filtroUsuario} ORDER BY nombre`, paramsEmp);
        const trabajadores = [];
        for (const emp of empleados) {
            const diasTotales = await calcularBalance(emp.id, anio);
            const diasAnuales = Math.floor(diasTotales); // sin decimales (13,5 -> 13)
            const { rows: vacs } = await db.query(
                `SELECT to_char(fecha_inicio,'YYYY-MM-DD') AS desde, to_char(fecha_fin,'YYYY-MM-DD') AS hasta
                 FROM vacaciones WHERE usuario_id = $1 AND estado = 'aprobada' AND EXTRACT(YEAR FROM fecha_inicio) = $2
                 ORDER BY fecha_inicio`, [emp.id, anio]);
            const periodos = vacs.map(v => ({ desde: v.desde, hasta: v.hasta, dias: calcularDiasLaborables(v.desde, v.hasta) }));
            const disfrutados = periodos.reduce((t, p) => t + p.dias, 0);
            trabajadores.push({
                nombre: emp.nombre,
                diasAnuales,
                periodos,
                disfrutados,
                pendientes: diasAnuales - disfrutados,
            });
        }
        res.json({ anio, empresa: 'HOSTEL CLEANING 2011, S.L.', trabajadores });
    } catch (err) {
        console.error("Error en registro-vacaciones:", err);
        res.status(500).json({ message: 'Error al generar el registro.' });
    }
});

// MODIFICADO: (EMPLEADO) El empleado solicita vacaciones con nuevas reglas
app.post('/api/solicitar-vacaciones', authenticateToken, async (req, res) => {
    const { fechaInicio, fechaFin } = req.body;
    const usuarioId = req.user.id;
    const anioActual = new Date().getFullYear();
    if (!fechaInicio || !fechaFin || new Date(fechaFin) < new Date(fechaInicio)) return res.status(400).json({ message: 'Fechas inválidas.' });

    try {
        const diasLaborablesSolicitados = calcularDiasLaborables(fechaInicio, fechaFin);
        if (diasLaborablesSolicitados < 5) return res.status(400).json({ message: `Debes solicitar un mínimo de 5 días laborables. Has solicitado ${diasLaborablesSolicitados}.` });
        if (diasLaborablesSolicitados > 10) return res.status(400).json({ message: `Puedes solicitar un máximo de 10 días laborables. Has solicitado ${diasLaborablesSolicitados}.` });
        
        const diasTotales = await calcularBalance(usuarioId, anioActual);
        const resVacaciones = await db.query("SELECT fecha_inicio, fecha_fin FROM vacaciones WHERE usuario_id = $1 AND estado IN ('aprobada', 'pendiente') AND EXTRACT(YEAR FROM fecha_inicio) = $2", [usuarioId, anioActual]);
        const diasComprometidos = resVacaciones.rows.reduce((total, vac) => total + calcularDiasLaborables(vac.fecha_inicio.toISOString().split('T')[0], vac.fecha_fin.toISOString().split('T')[0]), 0);
        const diasRestantes = diasTotales - diasComprometidos;

        if (diasLaborablesSolicitados > diasRestantes) return res.status(400).json({ message: `Días insuficientes. Solicitas ${diasLaborablesSolicitados} y solo te quedan ${diasRestantes.toFixed(2)} disponibles.` });
        
        await db.query('INSERT INTO vacaciones (usuario_id, fecha_inicio, fecha_fin, estado) VALUES ($1, $2, $3, $4)', [usuarioId, fechaInicio, fechaFin, 'pendiente']);
        res.status(201).json({ message: 'Solicitud de vacaciones enviada correctamente.' });
    } catch (err) { res.status(500).json({ message: 'Error al procesar la solicitud: ' + err.message }); }
});

// MODIFICADO: (EMPLEADO) Calcula su propio balance usando días laborables
app.get('/api/mis-vacaciones-restantes', authenticateToken, async (req, res) => {
    const usuarioId = req.user.id;
    const anioActual = new Date().getFullYear();
    try {
        const diasTotales = await calcularBalance(usuarioId, anioActual);
        
        const sqlVacaciones = `SELECT fecha_inicio, fecha_fin FROM vacaciones WHERE usuario_id = $1 AND estado = 'aprobada' AND EXTRACT(YEAR FROM fecha_inicio) = $2`;
        const resVacaciones = await db.query(sqlVacaciones, [usuarioId, anioActual]);
        
        let diasGastados = 0;
        resVacaciones.rows.forEach(vac => {
            diasGastados += calcularDiasLaborables(vac.fecha_inicio.toISOString().split('T')[0], vac.fecha_fin.toISOString().split('T')[0]);
        });
        
        const diasRestantes = diasTotales - diasGastados;
        
        const { rows } = await db.query('SELECT fecha_contratacion FROM usuarios WHERE id = $1', [usuarioId]);
        const fechaContratacion = rows.length > 0 ? rows[0].fecha_contratacion : null;

        res.json({ 
            diasTotales: parseFloat(diasTotales.toFixed(2)), 
            diasGastados, 
            diasRestantes: parseFloat(diasRestantes.toFixed(2)),
            fechaContratacion // Se envía la fecha al frontend
        });
    } catch(err) { 
        res.status(500).json({ message: 'Error al calcular días restantes: ' + err.message }); 
    }
});


// --- RUTAS SIN CAMBIOS NECESARIOS ---
app.put('/api/vacaciones/:id', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin' && req.user.rol !== 'gestor_vacaciones') return res.sendStatus(403);
    const { id } = req.params;
    const { fechaInicio, fechaFin } = req.body;
    if (!fechaInicio || !fechaFin) return res.status(400).json({ message: 'Faltan las fechas de inicio y fin.' });
    try {
        const sql = 'UPDATE vacaciones SET fecha_inicio = $1, fecha_fin = $2 WHERE id = $3';
        const result = await db.query(sql, [fechaInicio, fechaFin, id]);
        if (result.rowCount === 0) return res.status(404).json({ message: 'Periodo de vacaciones no encontrado.' });
        res.json({ message: 'Vacaciones actualizadas correctamente.' });
    } catch (err) {
        res.status(500).json({ message: 'Error al actualizar las vacaciones.' });
    }
});

app.delete('/api/vacaciones/:id', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin' && req.user.rol !== 'gestor_vacaciones') return res.sendStatus(403);
    const { id } = req.params;
    try {
        const sql = 'DELETE FROM vacaciones WHERE id = $1';
        const result = await db.query(sql, [id]);
        if (result.rowCount === 0) return res.status(404).json({ message: 'Periodo de vacaciones no encontrado.' });
        res.json({ message: 'Vacaciones eliminadas correctamente.' });
    } catch (err) {
        res.status(500).json({ message: 'Error al eliminar las vacaciones.' });
    }
});

// --- RUTA AÑADIDA: Obtiene las solicitudes pendientes para el admin/gestor ---
app.get('/api/vacaciones-pendientes', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin' && req.user.rol !== 'gestor_vacaciones') return res.sendStatus(403);
    try {
        const { rows } = await db.query("SELECT v.id, u.nombre, v.fecha_inicio, v.fecha_fin FROM vacaciones v JOIN usuarios u ON v.usuario_id = u.id WHERE v.estado = 'pendiente' ORDER BY v.id ASC");
        res.json(rows);
    } catch(err) { res.status(500).json({ message: 'Error al obtener solicitudes.' }); }
});

// --- RUTA AÑADIDA: Permite al admin/gestor aprobar o rechazar solicitudes ---
app.put('/api/vacaciones/:id/gestionar', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin' && req.user.rol !== 'gestor_vacaciones') return res.sendStatus(403);
    const { nuevoEstado } = req.body;
    if (!['aprobada', 'rechazada'].includes(nuevoEstado)) return res.status(400).json({ message: 'Estado no válido.' });
    try {
        const result = await db.query("UPDATE vacaciones SET estado = $1 WHERE id = $2 AND estado = 'pendiente'", [nuevoEstado, req.params.id]);
        if (result.rowCount === 0) return res.status(404).json({ message: 'Solicitud no encontrada o ya gestionada.' });
        res.json({ message: `Solicitud ${nuevoEstado}.` });
    } catch(err) { res.status(500).json({ message: 'Error al gestionar.' }); }
});

app.get('/api/fix-vacation-days', authenticateToken, async(req, res) => {
    if (req.user.rol !== 'admin') return res.sendStatus(403);
    try {
        // MODIFICADO: Actualiza a 20 días
        await db.query("UPDATE usuarios SET dias_vacaciones_anuales = 20 WHERE rol = 'empleado' AND (dias_vacaciones_anuales IS NULL OR dias_vacaciones_anuales != 20)");
        res.send('Datos de vacaciones de usuarios existentes actualizados a 20 días laborables.');
    } catch (e) {
        res.status(500).send('Error al actualizar: ' + e.message);
    }
});

// --- NUEVA RUTA: Obtener estado de fichaje para un usuario específico (pública) ---
app.get('/api/estado-rapido', async (req, res) => {
    const { usuarioId } = req.query; // Obtenemos el ID del empleado desde la URL

    if (!usuarioId) {
        return res.status(400).json({ message: 'Falta el ID del empleado.' });
    }

    // La consulta es similar a la de /api/estado, pero usando el ID que nos pasan
    const sql = `SELECT tipo FROM registros WHERE usuario_id = $1 AND fecha_hora::date = CURRENT_DATE ORDER BY fecha_hora DESC LIMIT 1`;
    try {
        const result = await db.query(sql, [usuarioId]);
        
        // Si no hay registros hoy, su estado es 'salida' (listo para entrar)
        const ultimoEstado = result.rows.length > 0 ? result.rows[0].tipo : 'salida';
        
        res.json({ estado: ultimoEstado });
    } catch (err) {
        console.error("Error al consultar el estado rápido:", err);
        res.status(500).json({ message: 'Error del servidor al consultar el estado.' });
    }
});

// (ADMIN) Subir una nueva nómina para un usuario
app.post('/api/nominas', authenticateToken, upload.single('nomina'), async (req, res) => {
    if (req.user.rol !== 'admin') {
        return res.status(403).json({ message: 'Acceso denegado.' });
    }
    const { usuarioId, mesAnio } = req.body;
    if (!req.file || !usuarioId || !mesAnio) {
        return res.status(400).json({ message: 'Faltan datos (empleado, mes/año o archivo).' });
    }
    const [anio, mes] = mesAnio.split('-');
    try {
        const fileExtension = path.extname(req.file.originalname);
        const randomName = crypto.randomBytes(16).toString('hex');
        const fileName = `${randomName}${fileExtension}`;
        const putCommand = new PutObjectCommand({
            Bucket: process.env.R2_BUCKET_NAME,
            Key: `nominas/${fileName}`,
            Body: req.file.buffer,
            ContentType: req.file.mimetype
        });
        await s3Client.send(putCommand);
        const archivo_path = `${process.env.R2_PUBLIC_URL}/nominas/${fileName}`;
        const sql = `
            INSERT INTO nominas (usuario_id, mes, anio, nombre_archivo, archivo_path) 
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (usuario_id, mes, anio) DO UPDATE SET
            nombre_archivo = EXCLUDED.nombre_archivo,
            archivo_path = EXCLUDED.archivo_path,
            fecha_subida = CURRENT_TIMESTAMP;
        `;
        await db.query(sql, [usuarioId, parseInt(mes), parseInt(anio), req.file.originalname, archivo_path]);
        res.status(201).json({ message: 'Nómina subida y asignada correctamente.' });
    } catch (err) {
        console.error("Error al subir la nómina:", err);
        res.status(500).json({ message: 'Error del servidor al procesar la nómina.' });
    }
});

// (ADMIN) Ver todas las nóminas subidas
app.get('/api/nominas/admin', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') {
        return res.status(403).json({ message: 'Acceso denegado.' });
    }
    try {
        const sql = `
            SELECT n.id, u.nombre AS nombre_empleado, n.mes, n.anio, n.nombre_archivo, n.fecha_subida
            FROM nominas n JOIN usuarios u ON n.usuario_id = u.id
            ORDER BY n.anio DESC, n.mes DESC, u.nombre ASC
        `;
        const { rows } = await db.query(sql);
        res.json(rows);
    } catch (err) { res.status(500).json({ message: 'Error del servidor.' }); }
});

// (ADMIN) Eliminar una nómina
app.delete('/api/nominas/:id', authenticateToken, async (req, res) => {
    if (req.user.rol !== 'admin') return res.status(403).json({ message: 'Acceso denegado.' });
    const { id } = req.params;
    try {
        const selectRes = await db.query('SELECT archivo_path FROM nominas WHERE id = $1', [id]);
        if (selectRes.rowCount === 0) return res.status(404).json({ message: 'Nómina no encontrada.' });
        const filePath = selectRes.rows[0].archivo_path;
        if (filePath) {
            const fileName = filePath.substring(filePath.lastIndexOf('/') + 1);
            const deleteCommand = new DeleteObjectCommand({ Bucket: process.env.R2_BUCKET_NAME, Key: `nominas/${fileName}` });
            await s3Client.send(deleteCommand);
        }
        await db.query('DELETE FROM nominas WHERE id = $1', [id]);
        res.json({ message: 'Nómina eliminada correctamente.' });
    } catch (err) { res.status(500).json({ message: 'Error del servidor.' }); }
});

// (EMPLEADO) Ver SUS PROPIAS nóminas
app.get('/api/mis-nominas', authenticateToken, async (req, res) => {
    const usuarioId = req.user.id;
    try {
        const sql = `
            SELECT id, mes, anio, nombre_archivo, archivo_path, fecha_subida
            FROM nominas WHERE usuario_id = $1 ORDER BY anio DESC, mes DESC
        `;
        const { rows } = await db.query(sql, [usuarioId]);
        res.json(rows);
    } catch (err) { res.status(500).json({ message: 'Error del servidor.' }); }
});


// En server.js
// --- LÓGICA RESTAURADA A LA VERSIÓN CORRECTA ---
app.get('/api/mis-vacaciones', authenticateToken, async (req, res) => {
    const usuarioId = req.user.id;
    try {
        const sql = `
            SELECT id, 'Mis Vacaciones' as title, fecha_inicio as start, fecha_fin as end 
            FROM vacaciones 
            WHERE usuario_id = $1 AND estado = 'aprobada'
        `;
        const { rows } = await db.query(sql, [usuarioId]);
        res.json(rows); // Ahora devuelve un array de eventos
    } catch(err) {
        res.status(500).json({ message: 'Error al obtener mis vacaciones.' });
    }
});

app.get('/api/mis-solicitudes', authenticateToken, async (req, res) => {
    try {
        const { rows } = await db.query("SELECT fecha_inicio, fecha_fin, estado FROM vacaciones WHERE usuario_id = $1 ORDER BY fecha_inicio DESC", [req.user.id]);
        res.json(rows);
    } catch(err) { res.status(500).json({ message: 'Error al obtener tus solicitudes.' }); }
});

// =================================================================
// INICIO DEL SERVIDOR
// =================================================================
const startServer = async () => {
    try {
        await db.init();
        app.listen(PORT, '0.0.0.0', () => {
            console.log(`Servidor corriendo y accesible en la red en el puerto ${PORT}`);
        });
    } catch (error) {
        console.error("No se pudo iniciar el servidor:", error);
        process.exit(1);
    }
};

startServer();