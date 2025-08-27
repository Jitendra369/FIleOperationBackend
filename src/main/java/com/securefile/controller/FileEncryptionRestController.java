package com.securefile.controller;


import com.securefile.dtos.FIlesOperationDto;
import com.securefile.service.FileService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.File;
import java.util.HashMap;
import java.util.Map;
import java.util.Arrays;
import java.util.List;

@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*")
public class FileEncryptionRestController {

    @Autowired
    private FileService fileService;

    /**
     * Get all encrypted files
     * GET /api/files
     */
    @GetMapping("/files")
    public ResponseEntity<Map<String, Object>> getEncryptedFiles() {
        Map<String, Object> response = new HashMap<>();

        try {
            String[] encryptedFiles = fileService.listEncryptedFiles();
            List<String> filesList = Arrays.asList(encryptedFiles);

            response.put("success", true);
            response.put("message", "Files retrieved successfully");
            response.put("files", filesList);
            response.put("count", filesList.size());

            return ResponseEntity.ok(response);

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", "Failed to retrieve files: " + e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
        }
    }

    /**
     * Encrypt a file
     * POST /api/encrypt
     */
    @PostMapping("/encrypt")
    public ResponseEntity<Map<String, Object>> encryptFile(
            @RequestParam("file") MultipartFile file,
            @RequestParam("passkey") String passkey) {

        Map<String, Object> response = new HashMap<>();

        try {
            // Validate inputs
            if (file.isEmpty()) {
                response.put("success", false);
                response.put("error", "No file provided");
                return ResponseEntity.badRequest().body(response);
            }

            if (passkey == null || passkey.trim().isEmpty()) {
                response.put("success", false);
                response.put("error", "Passkey is required");
                return ResponseEntity.badRequest().body(response);
            }

            // Process encryption
            FileService.FileProcessingResult result = fileService.encryptFile(file, passkey);

            response.put("success", true);
            response.put("message", "File encrypted successfully");
            response.put("data", createEncryptionResponse(result));

            return ResponseEntity.ok(response);

        } catch (IllegalArgumentException e) {
            response.put("success", false);
            response.put("error", e.getMessage());
            return ResponseEntity.badRequest().body(response);

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", "Encryption failed: " + e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
        }
    }

    @PostMapping("/encrypt/multi")
    public ResponseEntity<Map<String, Object>> encrypMultipletFile(
           @RequestBody FIlesOperationDto fIlesOperationDto
            ) {

        Map<String, Object> response = new HashMap<>();

        List<String> allFilesOfTheLocation = fileService.scanAllFilesFormFolder(fIlesOperationDto);

        try {
            // Validate inputs
            if (fIlesOperationDto.getFolderPath().isEmpty()) {
                response.put("success", false);
                response.put("error", "No file provided");
                return ResponseEntity.badRequest().body(response);
            }

            if (fIlesOperationDto.getSecreteKey() == null || fIlesOperationDto.getSecreteKey().trim().isEmpty()) {
                response.put("success", false);
                response.put("error", "Passkey is required");
                return ResponseEntity.badRequest().body(response);
            }

            // Process encryption
            fileService.encryptMultipleFile( allFilesOfTheLocation, fIlesOperationDto.getSecreteKey());

//            response.put("success", true);
//            response.put("message", "File encrypted successfully");
//            response.put("data", createEncryptionResponse(result));

            String filePath = fileService.getEncryptedFilesLocation() + File.separator + "encrypted" + File.separator;
            filePath = filePath.replace("/","\\");
            response.put("fileLocation", filePath);
            return ResponseEntity.ok(response);

        } catch (IllegalArgumentException e) {
            response.put("success", false);
            response.put("error", e.getMessage());
            return ResponseEntity.badRequest().body(response);

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", "Encryption failed: " + e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
        }
    }

    @PostMapping("/decrypt/multi")
    public ResponseEntity<?> decryptMultipleFile(
            @RequestBody FIlesOperationDto fIlesOperationDto ) {

        Map<String, Object> response = new HashMap<>();

        try {
            // Validate inputs
            if (fIlesOperationDto.getFolderPath() == null || fIlesOperationDto.getFolderPath().isEmpty()) {
                response.put("success", false);
                response.put("error", "Encrypted file name is required");
                return ResponseEntity.badRequest().body(response);
            }

            if (fIlesOperationDto.getSecreteKey() == null || fIlesOperationDto.getSecreteKey().trim().isEmpty()) {
                response.put("success", false);
                response.put("error", "Passkey is required");
                return ResponseEntity.badRequest().body(response);
            }
            List<String> allFilesOfTheLocation = fileService.scanAllFilesFormFolder(fIlesOperationDto);
            // Process decryption
            fileService.decryptMultiFile(allFilesOfTheLocation, fIlesOperationDto.getSecreteKey());

//            HttpHeaders httpHeaders = new HttpHeaders();
//            httpHeaders.setContentType(MediaType.APPLICATION_OCTET_STREAM);
//            httpHeaders.setContentDispositionFormData("attachment", result.getOriginalFileName());
//            httpHeaders.setContentLength(result.getDecryptedData().length);
////            response.put("success", true);
//            response.put("message", "File decrypted successfully");
//            response.put("data", createDecryptionResponse(result));

//            return ResponseEntity.ok(response);
//            return ResponseEntity.ok()
//                    .headers(httpHeaders)
//                    .body(result.getDecryptedData());

        } catch (java.io.FileNotFoundException e) {
            response.put("success", false);
//            response.put("error", "Encrypted file not found: " + encryptedFileName);
            e.printStackTrace();
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(response);

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", "Decryption failed: " + e.getMessage());
            e.printStackTrace();
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(response);
        }

        return ResponseEntity.status(HttpStatus.OK).body("Files decrypted successfully");
    }

    /**
     * Decrypt a file
     * POST /api/decrypt
     */
    @PostMapping("/decrypt")
    public ResponseEntity<?> decryptFile(
            @RequestParam("encryptedFileName") String encryptedFileName,
            @RequestParam("passkey") String passkey) {

        Map<String, Object> response = new HashMap<>();

        try {
            // Validate inputs
            if (encryptedFileName == null || encryptedFileName.trim().isEmpty()) {
                response.put("success", false);
                response.put("error", "Encrypted file name is required");
                return ResponseEntity.badRequest().body(response);
            }

            if (passkey == null || passkey.trim().isEmpty()) {
                response.put("success", false);
                response.put("error", "Passkey is required");
                return ResponseEntity.badRequest().body(response);
            }

            // Process decryption
            FileService.FileProcessingResult result = fileService.decryptFile(encryptedFileName, passkey);

            HttpHeaders httpHeaders = new HttpHeaders();
            httpHeaders.setContentType(MediaType.APPLICATION_OCTET_STREAM);
            httpHeaders.setContentDispositionFormData("attachment", result.getOriginalFileName());
            httpHeaders.setContentLength(result.getDecryptedData().length);
//            response.put("success", true);
//            response.put("message", "File decrypted successfully");
//            response.put("data", createDecryptionResponse(result));

//            return ResponseEntity.ok(response);
            return ResponseEntity.ok()
                    .headers(httpHeaders)
                    .body(result.getDecryptedData());

        } catch (java.io.FileNotFoundException e) {
            response.put("success", false);
            response.put("error", "Encrypted file not found: " + encryptedFileName);
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(response);

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", "Decryption failed: " + e.getMessage());
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(response);
        }
    }

    /**
     * Download encrypted file
     * GET /api/download/encrypted/{fileName}
     */
    @GetMapping("/download/encrypted/{fileName}")
    public ResponseEntity<?> downloadEncryptedFile(@PathVariable String fileName) {
        try {
            byte[] fileData = fileService.getFileBytes("encrypted/" + fileName);

            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + fileName + "\"")
                    .contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .contentLength(fileData.length)
                    .body(new ByteArrayResource(fileData));

        } catch (java.io.FileNotFoundException e) {
            Map<String, Object> response = new HashMap<>();
            response.put("success", false);
            response.put("error", "File not found: " + fileName);
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(response);

        } catch (Exception e) {
            Map<String, Object> response = new HashMap<>();
            response.put("success", false);
            response.put("error", "Failed to download file: " + e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
        }
    }

    /**
     * Download decrypted file (requires decryption first)
     * POST /api/download/decrypted
     */
    @PostMapping("/download/decrypted")
    public ResponseEntity<?> downloadDecryptedFile(
            @RequestParam("encryptedFileName") String encryptedFileName,
            @RequestParam("passkey") String passkey) {

        try {
            // Decrypt the file
            FileService.FileProcessingResult result = fileService.decryptFile(encryptedFileName, passkey);

            String originalFileName = result.getOriginalFileName();
            byte[] decryptedData = result.getDecryptedData();

            // Determine content type based on file extension
            String contentType = determineContentType(originalFileName);

            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + originalFileName + "\"")
                    .contentType(MediaType.parseMediaType(contentType))
                    .contentLength(decryptedData.length)
                    .body(new ByteArrayResource(decryptedData));

        } catch (java.io.FileNotFoundException e) {
            Map<String, Object> response = new HashMap<>();
            response.put("success", false);
            response.put("error", "Encrypted file not found: " + encryptedFileName);
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(response);

        } catch (Exception e) {
            Map<String, Object> response = new HashMap<>();
            response.put("success", false);
            response.put("error", "Failed to decrypt and download file: " + e.getMessage());
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(response);
        }
    }

    /**
     * Delete an encrypted file
     * DELETE /api/files/{fileName}
     */
    @DeleteMapping("/files/{fileName}")
    public ResponseEntity<Map<String, Object>> deleteFile(@PathVariable String fileName) {
        Map<String, Object> response = new HashMap<>();

        try {
            boolean deleted = fileService.deleteFile(fileName);

            if (deleted) {
                response.put("success", true);
                response.put("message", "File deleted successfully");
            } else {
                response.put("success", false);
                response.put("error", "File not found or could not be deleted");
                return ResponseEntity.status(HttpStatus.NOT_FOUND).body(response);
            }

            return ResponseEntity.ok(response);

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", "Failed to delete file: " + e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
        }
    }

    /**
     * Get file information
     * GET /api/files/{fileName}/info
     */
    @GetMapping("/files/{fileName}/info")
    public ResponseEntity<Map<String, Object>> getFileInfo(@PathVariable String fileName) {
        Map<String, Object> response = new HashMap<>();

        try {
            byte[] fileData = fileService.getFileBytes("encrypted/" + fileName);
            String originalFileName = extractOriginalFileName(fileName);

            Map<String, Object> fileInfo = new HashMap<>();
            fileInfo.put("encryptedFileName", fileName);
            fileInfo.put("originalFileName", originalFileName);
            fileInfo.put("encryptedSize", fileData.length);
            fileInfo.put("sizeFormatted", formatFileSize(fileData.length));

            response.put("success", true);
            response.put("message", "File information retrieved successfully");
            response.put("fileInfo", fileInfo);

            return ResponseEntity.ok(response);

        } catch (java.io.FileNotFoundException e) {
            response.put("success", false);
            response.put("error", "File not found: " + fileName);
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(response);

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", "Failed to get file info: " + e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
        }
    }

    /**
     * Health check endpoint
     * GET /api/health
     */
    @GetMapping("/health")
    public ResponseEntity<Map<String, Object>> healthCheck() {
        Map<String, Object> response = new HashMap<>();
        response.put("status", "OK");
        response.put("service", "File Encryption API");
        response.put("timestamp", System.currentTimeMillis());
        return ResponseEntity.ok(response);
    }

    /**
     * Validate passkey strength
     * POST /api/validate-passkey
     */
    @PostMapping("/validate-passkey")
    public ResponseEntity<Map<String, Object>> validatePasskey(@RequestParam("passkey") String passkey) {
        Map<String, Object> response = new HashMap<>();

        try {
//            boolean isValid = fileService.validatePasskey(passkey);

            response.put("success", true);
//            response.put("valid", isValid);
//            response.put("message", isValid ? "Passkey is strong" : "Passkey does not meet requirements");
            response.put("requirements", getPasskeyRequirements());

            return ResponseEntity.ok(response);

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", "Failed to validate passkey: " + e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
        }
    }

    // Helper methods

    private Map<String, Object> createEncryptionResponse(FileService.FileProcessingResult result) {
        Map<String, Object> data = new HashMap<>();
        data.put("encryptedFileName", result.getEncryptedFileName());
        data.put("originalFileName", result.getOriginalFileName());
        data.put("originalSize", result.getOriginalSize());
        data.put("encryptedSize", result.getEncryptedSize());
        data.put("originalSizeFormatted", formatFileSize(result.getOriginalSize()));
        data.put("encryptedSizeFormatted", formatFileSize(result.getEncryptedSize()));
        data.put("compressionRatio", calculateCompressionRatio(result.getOriginalSize(), result.getEncryptedSize()));
        return data;
    }

    private Map<String, Object> createDecryptionResponse(FileService.FileProcessingResult result) {
        Map<String, Object> data = new HashMap<>();
        data.put("originalFileName", result.getOriginalFileName());
        data.put("encryptedFileName", result.getEncryptedFileName());
        data.put("decryptedSize", result.getOriginalSize());
        data.put("decryptedSizeFormatted", formatFileSize(result.getOriginalSize()));
        data.put("downloadAvailable", true);
        return data;
    }

    private String determineContentType(String fileName) {
        String extension = fileName.substring(fileName.lastIndexOf(".") + 1).toLowerCase();

        switch (extension) {
            case "txt": return "text/plain";
            case "pdf": return "application/pdf";
            case "jpg": case "jpeg": return "image/jpeg";
            case "png": return "image/png";
            case "gif": return "image/gif";
            case "doc": return "application/msword";
            case "docx": return "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
            case "xls": return "application/vnd.ms-excel";
            case "xlsx": return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
            case "zip": return "application/zip";
            case "json": return "application/json";
            case "xml": return "application/xml";
            default: return "application/octet-stream";
        }
    }

    private String extractOriginalFileName(String encryptedFileName) {
        if (encryptedFileName.endsWith(".enc")) {
            String withoutEnc = encryptedFileName.substring(0, encryptedFileName.lastIndexOf(".enc"));
            int lastUnderscore = withoutEnc.lastIndexOf("_");
            if (lastUnderscore > 0 && withoutEnc.length() - lastUnderscore == 9) {
                return withoutEnc.substring(0, lastUnderscore);
            }
            return withoutEnc;
        }
        return encryptedFileName;
    }

    private String formatFileSize(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format("%.1f KB", bytes / 1024.0);
        if (bytes < 1024 * 1024 * 1024) return String.format("%.1f MB", bytes / (1024.0 * 1024));
        return String.format("%.1f GB", bytes / (1024.0 * 1024 * 1024));
    }

    private double calculateCompressionRatio(long originalSize, long compressedSize) {
        if (originalSize == 0) return 0;
        return Math.round(((double) compressedSize / originalSize) * 100.0) / 100.0;
    }

    private Map<String, Object> getPasskeyRequirements() {
        Map<String, Object> requirements = new HashMap<>();
        requirements.put("minLength", 8);
        requirements.put("requiresUppercase", true);
        requirements.put("requiresLowercase", true);
        requirements.put("requiresDigit", true);
        requirements.put("description", "At least 8 characters with uppercase, lowercase, and digit");
        return requirements;
    }

    @PostMapping("/scan-folder")
    public List<String> scanAllFilesFormFolder(@RequestBody FIlesOperationDto fIlesOperationDto){
       return fileService.scanAllFilesFormFolder(fIlesOperationDto);
    }
}
