
package com.sigevi.api.config;

import jakarta.ws.rs.ApplicationPath;
import org.glassfish.jersey.server.ResourceConfig;

/**
 * Configuración principal de los servicios REST de SIGEVI.
 * Establece /api como ruta base de la API.
 */
@ApplicationPath("/api")
public class RestApplication extends ResourceConfig {

    public RestApplication() {
        packages("com.sigevi.api.resources");
    }
}
