const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const cors = require('cors');

const app = express();
app.use(cors());
app.use(express.json());

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

app.get('/', (req, res) => {
  res.send('API Escuela Marcela Paz funcionando correctamente');
});

// Registro de usuario (coincide con @POST("api/usuarios/registro"))
app.post('/api/usuarios/registro', async (req, res) => {
  const nombre = req.body.nombre || req.body.name || 'Usuario';
  const correo = req.body.correo || req.body.email;
  const contrasena = req.body.contrasena || req.body.password || req.body.clave;
  const rol = req.body.rol || 'docente';

  if (!correo || !contrasena) {
    return res.status(400).json({ error: 'Faltan correo o contraseña en la petición' });
  }

  try {
    const hash = await bcrypt.hash(contrasena, 10);
    const result = await pool.query(
      'INSERT INTO usuarios (nombre, correo, contrasena, rol) VALUES ($1, $2, $3, $4) RETURNING id, nombre, correo, rol',
      [nombre, correo, hash, rol]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    console.error('Error en registro:', err);
    res.status(400).json({ error: 'No se pudo registrar el usuario o el correo ya existe' });
  }
});

// Inicio de sesión (coincide con @POST("api/usuarios/login"))
app.post('/api/usuarios/login', async (req, res) => {
  const correo = req.body.correo || req.body.email;
  const contrasena = req.body.contrasena || req.body.password || req.body.clave;

  if (!correo || !contrasena) {
    return res.status(400).json({ error: 'Faltan correo o contraseña en la petición' });
  }

  try {
    const result = await pool.query('SELECT * FROM usuarios WHERE correo = $1', [correo]);
    if (result.rows.length === 0) {
      return res.status(401).json({ error: 'Usuario no encontrado' });
    }

    const usuario = result.rows[0];
    const valida = await bcrypt.compare(contrasena, usuario.contrasena);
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

// Obtener todos los tickets
app.get('/solicitudes', async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM solicitudes ORDER BY creado_en DESC');
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Error al obtener solicitudes' });
  }
});

// Crear un nuevo ticket
app.post('/solicitudes', async (req, res) => {
  const { usuario_id, titulo, descripcion, categoria } = req.body;
  try {
    const result = await pool.query(
      'INSERT INTO solicitudes (usuario_id, titulo, descripcion, categoria) VALUES ($1, $2, $3, $4) RETURNING *',
      [usuario_id, titulo, descripcion, categoria]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    res.status(400).json({ error: 'Error al crear la solicitud' });
  }
});

// Actualizar estado de un ticket
app.put('/solicitudes/:id', async (req, res) => {
  const { id } = req.params;
  const { estado } = req.body;
  try {
    const result = await pool.query(
      'UPDATE solicitudes SET estado = $1 WHERE id = $2 RETURNING *',
      [estado, id]
    );
    res.json(result.rows[0]);
  } catch (err) {
    res.status(400).json({ error: 'Error al actualizar estado' });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Servidor corriendo en puerto ${PORT}`));