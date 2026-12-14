const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const cors = require('cors');

const app = express();
app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ limit: '10mb', extended: true }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

// Alias foto_uri AS "fotoUri" para coincidir exactamente con SolicitudDto en Kotlin
const CAMPOS_SOLICITUD = 'id, asunto, sector, foto_uri AS "fotoUri", solicitante, fecha, estado, prioridad, respuesta';

app.get('/', (req, res) => {
  res.send('API Escuela Marcela Paz funcionando correctamente');
});

// -------------------- USUARIOS --------------------

app.post('/api/usuarios/registro', async (req, res) => {
  console.log('Body recibido en registro:', req.body);

  const nombre = req.body.nombre || req.body.name;
  const correo = req.body.correo || req.body.email;
  const contrasena = req.body.contrasena || req.body.password || req.body.clave;
  const rol = req.body.rol || req.body.role || 'DOCENTE';

  if (!nombre || !correo || !contrasena) {
    return res.status(400).json({
      error: 'Faltan datos obligatorios',
      recibido: Object.keys(req.body || {})
    });
  }

  try {
    const hash = await bcrypt.hash(String(contrasena), 10);
    const rolNormalizado = String(rol).trim().toUpperCase();
    const result = await pool.query(
      'INSERT INTO usuarios (nombre, correo, contrasena, rol) VALUES ($1, $2, $3, $4) RETURNING id, nombre, correo, rol',
      [String(nombre).trim(), String(correo).trim().toLowerCase(), hash, rolNormalizado]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).json({ error: 'Ya existe una cuenta con ese correo' });
    }
    console.error('Error en registro:', err);
    res.status(400).json({ error: 'No se pudo registrar el usuario', detalle: err.message });
  }
});

app.post('/api/usuarios/login', async (req, res) => {
  const correo = req.body.correo || req.body.email;
  const contrasena = req.body.contrasena || req.body.password || req.body.clave;

  if (!correo || !contrasena) {
    return res.status(400).json({ error: 'Faltan credenciales' });
  }

  try {
    const result = await pool.query(
      'SELECT * FROM usuarios WHERE correo = $1',
      [String(correo).trim().toLowerCase()]
    );
    if (result.rows.length === 0) {
      return res.status(401).json({ error: 'Usuario no encontrado' });
    }

    const usuario = result.rows[0];
    const valida = await bcrypt.compare(String(contrasena), usuario.contrasena);
    if (!valida) {
      return res.status(401).json({ error: 'Contraseña incorrecta' });
    }

    delete usuario.contrasena;
    res.json(usuario);
  } catch (err) {
    console.error('Error en login:', err);
    res.status(500).json({ error: 'Error en el servidor' });
  }
});

// -------------------- SOLICITUDES (TICKETS) --------------------

// GET /api/solicitudes -> obtenerTodas()
app.get('/api/solicitudes', async (req, res) => {
  try {
    const result = await pool.query(`SELECT ${CAMPOS_SOLICITUD} FROM solicitudes ORDER BY id DESC`);
    res.json(result.rows);
  } catch (err) {
    console.error('Error al listar solicitudes:', err);
    res.status(500).json({ error: 'Error al obtener solicitudes' });
  }
});

// POST /api/solicitudes -> crear()
app.post('/api/solicitudes', async (req, res) => {
  const { asunto, sector, fotoUri, solicitante, fecha, estado, prioridad, respuesta } = req.body;

  try {
    const result = await pool.query(
      `INSERT INTO solicitudes (asunto, sector, foto_uri, solicitante, fecha, estado, prioridad, respuesta)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
       RETURNING ${CAMPOS_SOLICITUD}`,
      [
        asunto,
        sector || 'Sin especificar',
        fotoUri || null,
        solicitante,
        fecha,
        estado || 'ABIERTA',
        prioridad || 'SIN_ASIGNAR',
        respuesta || ''
      ]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    console.error('Error al crear solicitud:', err);
    res.status(400).json({ error: 'Error al crear la solicitud' });
  }
});

// PUT /api/solicitudes/:id -> actualizar() y actualizarPrioridad()
app.put('/api/solicitudes/:id', async (req, res) => {
  const { id } = req.params;
  const { asunto, sector, fotoUri, solicitante, fecha, estado, prioridad, respuesta } = req.body;

  try {
    const result = await pool.query(
      `UPDATE solicitudes
       SET asunto = COALESCE($1, asunto),
           sector = COALESCE($2, sector),
           foto_uri = $3,
           solicitante = COALESCE($4, solicitante),
           fecha = COALESCE($5, fecha),
           estado = COALESCE($6, estado),
           prioridad = COALESCE($7, prioridad),
           respuesta = COALESCE($8, respuesta)
       WHERE id = $9
       RETURNING ${CAMPOS_SOLICITUD}`,
      [asunto, sector, fotoUri || null, solicitante, fecha, estado, prioridad, respuesta ?? '', id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Solicitud no encontrada' });
    }
    res.json(result.rows[0]);
  } catch (err) {
    console.error('Error al actualizar solicitud:', err);
    res.status(400).json({ error: 'Error al actualizar la solicitud' });
  }
});

// DELETE /api/solicitudes/:id -> eliminar()
app.delete('/api/solicitudes/:id', async (req, res) => {
  const { id } = req.params;
  try {
    const result = await pool.query('DELETE FROM solicitudes WHERE id = $1 RETURNING id', [id]);
    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Solicitud no encontrada' });
    }
    res.status(204).send();
  } catch (err) {
    console.error('Error al eliminar solicitud:', err);
    res.status(400).json({ error: 'Error al eliminar la solicitud' });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Servidor corriendo en puerto ${PORT}`));