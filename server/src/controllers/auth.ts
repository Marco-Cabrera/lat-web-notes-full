import { Request, Response } from "express";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import User from "../models/user.js";

const SALT_ROUNDS = 10;

export async function register(req: Request, res: Response): Promise<void> {
  try {
    const { email, password, name } = req.body as {
      email?: unknown;
      password?: unknown;
      name?: unknown;
    };

    if (!email || !password || !name) {
      res.status(400).json({
        success: false,
        data: null,
        error: { message: "Todos los campos son obligatorios" },
      });
      return;
    }

    if (typeof email !== "string" || typeof password !== "string") {
      res.status(400).json({
        success: false,
        data: null,
        error: { message: "Los campos email y password deben ser texto" },
      });
      return;
    }

    if (password.length < 8) {
      res.status(400).json({
        success: false,
        data: null,
        error: { message: "La contraseña debe tener al menos 8 caracteres" },
      });
      return;
    }

    const existingUser = await User.findOne({ email });
    if (existingUser) {
      res.status(409).json({
        success: false,
        data: null,
        error: { message: "El correo ya está registrado" },
      });
      return;
    }

    const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);

    const user = await User.create({
      email,
      password: passwordHash,
      name,
    });

    const jwtSecret = process.env.JWT_SECRET;
    if (!jwtSecret) {
      res.status(500).json({
        success: false,
        data: null,
        error: { message: "Configuración de servidor incompleta" },
      });
      return;
    }

    const token = jwt.sign({ userId: user._id.toString() }, jwtSecret, {
      expiresIn: "7d",
    });

    res.status(201).json({
      success: true,
      data: {
        token,
        user: {
          id: user._id.toString(),
          email: user.email,
          name: user.name,
        },
      },
      error: null,
    });
  } catch (err) {
    res.status(500).json({
      success: false,
      data: null,
      error: { message: (err as Error).message || "Error al registrar usuario" },
    });
  }
}

export async function login(req: Request, res: Response): Promise<void> {
  try {
    const { email, password } = req.body as {
      email?: unknown;
      password?: unknown;
    };

    if (!email || !password) {
      res.status(400).json({
        success: false,
        data: null,
        error: { message: "Correo y contraseña obligatorios" },
      });
      return;
    }

    if (typeof email !== "string" || typeof password !== "string") {
      res.status(400).json({
        success: false,
        data: null,
        error: { message: "Los campos email y password deben ser texto" },
      });
      return;
    }

    const user = await User.findOne({ email });
    if (!user) {
      res.status(401).json({
        success: false,
        data: null,
        error: { message: "Credenciales inválidas" },
      });
      return;
    }

    const isValid = await bcrypt.compare(password, user.password);
    if (!isValid) {
      res.status(401).json({
        success: false,
        data: null,
        error: { message: "Credenciales inválidas" },
      });
      return;
    }

    const jwtSecret = process.env.JWT_SECRET;
    if (!jwtSecret) {
      res.status(500).json({
        success: false,
        data: null,
        error: { message: "Configuración de servidor incompleta" },
      });
      return;
    }

    const token = jwt.sign({ userId: user._id.toString() }, jwtSecret, {
      expiresIn: "7d",
    });

    res.status(200).json({
      success: true,
      data: {
        token,
        user: {
          id: user._id.toString(),
          email: user.email,
          name: user.name,
        },
      },
      error: null,
    });
  } catch (err) {
    res.status(500).json({
      success: false,
      data: null,
      error: { message: (err as Error).message || "Error al iniciar sesión" },
    });
  }
}

export async function getProfile(req: Request, res: Response): Promise<void> {
  try {
    const authReq = req as Request & { userId?: string; user?: { id?: string } };
    const userId = authReq.userId ?? authReq.user?.id;

    if (!userId) {
      res.status(401).json({
        success: false,
        data: null,
        error: { message: "No autorizado" },
      });
      return;
    }

    const user = await User.findById(userId).select("-password");
    if (!user) {
      res.status(404).json({
        success: false,
        data: null,
        error: { message: "Usuario no encontrado" },
      });
      return;
    }

    res.status(200).json({
      success: true,
      data: {
        user: {
          id: user._id.toString(),
          email: user.email,
          name: user.name,
        },
      },
      error: null,
    });
  } catch (err) {
    res.status(500).json({
      success: false,
      data: null,
      error: { message: (err as Error).message || "Error al obtener perfil" },
    });
  }
}
