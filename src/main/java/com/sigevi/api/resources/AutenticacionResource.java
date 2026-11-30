
package com.sigevi.api.resources;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Servicio REST de autenticación de SIGEVI.
 *
 * Permite registrar usuarios e iniciar sesión.
 * Las contraseñas se almacenan mediante hash PBKDF2.
 */
@Path("/auth")
@Consumes(MediaType.APPLICATION_JSON)
@Produces(MediaType.APPLICATION_JSON)
public class AutenticacionResource {

    private static final Map<String, Cuenta> USUARIOS =
            new ConcurrentHashMap<>();

    private static final SecureRandom RANDOM = new SecureRandom();

    private static final int ITERACIONES = 120000;
    private static final int LONGITUD_HASH = 256;

    /**
     * Endpoint para registrar nuevos usuarios.
     * Método HTTP: POST
     * Ruta: /api/auth/registro
     */
    @POST
    @Path("/registro")
    public Response registrar(SolicitudAuth solicitud) {

        if (solicitud == null
                || solicitud.username == null
                || solicitud.password == null) {

            return respuesta(
                    Response.Status.BAD_REQUEST,
                    false,
                    "Debe proporcionar usuario y contraseña."
            );
        }

        String usuario = solicitud.username.trim().toLowerCase();
        String password = solicitud.password;

        if (usuario.isEmpty()) {
            return respuesta(
                    Response.Status.BAD_REQUEST,
                    false,
                    "El nombre de usuario es obligatorio."
            );
        }

        if (password.length() < 8) {
            return respuesta(
                    Response.Status.BAD_REQUEST,
                    false,
                    "La contraseña debe tener al menos 8 caracteres."
            );
        }

        if (USUARIOS.containsKey(usuario)) {
            return respuesta(
                    Response.Status.CONFLICT,
                    false,
                    "El usuario ya está registrado."
            );
        }

        try {
            byte[] salt = generarSalt();
            byte[] hash = generarHash(password, salt);

            Cuenta cuenta = new Cuenta(salt, hash);

            Cuenta anterior = USUARIOS.putIfAbsent(usuario, cuenta);

            if (anterior != null) {
                return respuesta(
                        Response.Status.CONFLICT,
                        false,
                        "El usuario ya está registrado."
                );
            }

            return respuesta(
                    Response.Status.CREATED,
                    true,
                    "Usuario registrado correctamente."
            );

        } catch (GeneralSecurityException e) {
            return respuesta(
                    Response.Status.INTERNAL_SERVER_ERROR,
                    false,
                    "No fue posible procesar el registro."
            );
        }
    }

    /**
     * Endpoint para iniciar sesión.
     * Método HTTP: POST
     * Ruta: /api/auth/login
     */
    @POST
    @Path("/login")
    public Response iniciarSesion(SolicitudAuth solicitud) {

        if (solicitud == null
                || solicitud.username == null
                || solicitud.password == null) {

            return respuesta(
                    Response.Status.BAD_REQUEST,
                    false,
                    "Debe proporcionar usuario y contraseña."
            );
        }

        String usuario = solicitud.username.trim().toLowerCase();

        Cuenta cuenta = USUARIOS.get(usuario);

        if (cuenta == null) {
            return respuesta(
                    Response.Status.UNAUTHORIZED,
                    false,
                    "Usuario o contraseña incorrectos."
            );
        }

        try {
            byte[] hashIngresado =
                    generarHash(solicitud.password, cuenta.salt);

            boolean valido = MessageDigest.isEqual(
                    cuenta.hash,
                    hashIngresado
            );

            if (valido) {
                return respuesta(
                        Response.Status.OK,
                        true,
                        "Inicio de sesión exitoso."
                );
            }

            return respuesta(
                    Response.Status.UNAUTHORIZED,
                    false,
                    "Usuario o contraseña incorrectos."
            );

        } catch (GeneralSecurityException e) {
            return respuesta(
                    Response.Status.INTERNAL_SERVER_ERROR,
                    false,
                    "No fue posible validar las credenciales."
            );
        }
    }

    /**
     * Genera una respuesta JSON uniforme.
     */
    private Response respuesta(
            Response.Status estado,
            boolean exitoso,
            String mensaje) {

        return Response.status(estado)
                .entity(new RespuestaAPI(exitoso, mensaje))
                .build();
    }

    /**
     * Genera una sal aleatoria para proteger cada contraseña.
     */
    private byte[] generarSalt() {

        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);

        return salt;
    }

    /**
     * Calcula el hash de la contraseña mediante PBKDF2.
     */
    private byte[] generarHash(String password, byte[] salt)
            throws GeneralSecurityException {

        PBEKeySpec especificacion = new PBEKeySpec(
                password.toCharArray(),
                salt,
                ITERACIONES,
                LONGITUD_HASH
        );

        try {
            SecretKeyFactory fabrica =
                    SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");

            return fabrica.generateSecret(especificacion).getEncoded();

        } finally {
            especificacion.clearPassword();
        }
    }

    /**
     * Modelo de datos recibido en las solicitudes JSON.
     */
    public static class SolicitudAuth {

        public String username;
        public String password;

        public SolicitudAuth() {
        }
    }

    /**
     * Modelo de respuesta enviado al cliente.
     */
    public static class RespuestaAPI {

        public boolean success;
        public String message;

        public RespuestaAPI() {
        }

        public RespuestaAPI(boolean success, String message) {
            this.success = success;
            this.message = message;
        }
    }

    /**
     * Representación interna de una cuenta registrada.
     */
    private static class Cuenta {

        private final byte[] salt;
        private final byte[] hash;

        private Cuenta(byte[] salt, byte[] hash) {
            this.salt = salt;
            this.hash = hash;
        }
    }
}
