package com.securefile.service;

import com.securefile.dtos.FIlesOperationDto;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.apache.commons.io.FilenameUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

@Service
public class FileService {

    @Autowired
    private EncryptionService encryptionService;

    @Value("${app.upload.base-directory:${user.home}/myapp}")
    private String baseDirectory;

    private static final Logger logger = LoggerFactory.getLogger(FileService.class);

    private String uploadDir;
    private String encryptedDir;


    public String getEncryptedFilesLocation(){
        return this.baseDirectory;
    }

    public String getUploadDir() {
        return uploadDir;
    }

    @PostConstruct
    public void init() {
        // Initialize absolute paths
        this.uploadDir = Paths.get(baseDirectory, "uploads").toString() + File.separator;
        this.encryptedDir = Paths.get(baseDirectory, "encrypted").toString() + File.separator;

        // Create directories with proper error handling
        createDirectoryIfNotExists(uploadDir);
        createDirectoryIfNotExists(encryptedDir);

        // Log the actual paths being used
        logger.info("Upload directory: {}", new File(uploadDir).getAbsolutePath());
        logger.info("Encrypted directory: {}", new File(encryptedDir).getAbsolutePath());
    }

    /**
     * Get the absolute path where files are stored
     */
    public String getEncryptedDirectoryPath() {
        return new File(encryptedDir).getAbsolutePath();
    }

    /**
     * Process file encryption
     */
    public FileProcessingResult encryptFile(MultipartFile file, String passkey) throws Exception {
        // Validate inputs
        if (file.isEmpty()) {
            throw new IllegalArgumentException("File is empty");
        }

        if (!encryptionService.isValidPasskey(passkey)) {
            throw new IllegalArgumentException("Passkey must be at least 8 characters with uppercase, lowercase, and digit");
        }

        // Read file data
        byte[] fileData = file.getBytes();
        String originalFileName = file.getOriginalFilename();

        // Encrypt the data
        EncryptionService.EncryptionResult result = encryptionService.encryptData(fileData, passkey);

        // Generate unique filename for encrypted file
        String encryptedFileName = generateEncryptedFileName(originalFileName);
        Path encryptedFilePath = Paths.get(encryptedDir, encryptedFileName);

        // Ensure parent directory exists
        Files.createDirectories(encryptedFilePath.getParent());

        // Save encrypted file with proper error handling
        try {
            Files.write(encryptedFilePath, result.getEncryptedBytes(),
                    StandardOpenOption.CREATE, StandardOpenOption.WRITE);
            logger.info("File encrypted and saved to: {}", encryptedFilePath.toAbsolutePath());
        } catch (IOException e) {
            logger.error("Failed to save encrypted file: {}", encryptedFilePath.toAbsolutePath(), e);
            throw new IOException("Failed to save encrypted file", e);
        }

        return new FileProcessingResult(
                encryptedFileName,
                encryptedFilePath.toString(),
                originalFileName,
                fileData.length,
                result.getEncryptedBytes().length,
                result.getBase64Encoded()
        );
    }

    public void encryptMultipleFile(List<String> filePath, String passkey) throws Exception {
        // Validate inputs
        if (filePath.isEmpty()) {
            throw new IllegalArgumentException("File is empty");
        }

        if (!encryptionService.isValidPasskey(passkey)) {
            throw new IllegalArgumentException("Passkey must be at least 8 characters with uppercase, lowercase, and digit");
        }

        for (String file : filePath){
            Path path = Paths.get(file);
            if (!Files.exists(path) || !Files.isRegularFile(path)){
                throw new FileNotFoundException("File not found: " + path.toAbsolutePath());
            }

            byte[] fileData = Files.readAllBytes(path);
            String originalFileName = path.getFileName().toString();
            EncryptionService.EncryptionResult result = encryptionService.encryptData(fileData, passkey);
            String encryptedFileName = generateEncryptedFileName(originalFileName);
            Path encryptedFilePath = Paths.get(encryptedDir, encryptedFileName);
            Files.createDirectories(encryptedFilePath.getParent());

            try {
                Files.write(encryptedFilePath, result.getEncryptedBytes(),
                        StandardOpenOption.CREATE, StandardOpenOption.WRITE);
                logger.info("File encrypted and saved to: {}", encryptedFilePath.toAbsolutePath());
            } catch (IOException e) {
                logger.error("Failed to save encrypted file: {}", encryptedFilePath.toAbsolutePath(), e);
                throw new IOException("Failed to save encrypted file", e);
            }

        }
    }
    /**
     * Process file decryption
     */
    public FileProcessingResult decryptFile(String encryptedFileName, String passkey) throws Exception {
        Path encryptedFilePath = Paths.get(encryptedDir, encryptedFileName);

        if (!Files.exists(encryptedFilePath)) {
            logger.error("Encrypted file not found at: {}", encryptedFilePath.toAbsolutePath());
            throw new FileNotFoundException("Encrypted file not found: " + encryptedFileName +
                    " (Expected at: " + encryptedFilePath.toAbsolutePath() + ")");
        }

        // Read encrypted file
        byte[] encryptedData = Files.readAllBytes(encryptedFilePath);

        // Decrypt the data
        byte[] decryptedData = encryptionService.decryptData(encryptedData, passkey);

        // Extract original filename (remove .enc extension and UUID)
        String originalFileName = extractOriginalFileName(encryptedFileName);

        return new FileProcessingResult(
                encryptedFileName,
                encryptedFilePath.toString(),
                originalFileName,
                decryptedData.length,
                encryptedData.length,
                null,
                decryptedData
        );
    }

    public void decryptMultiFile(List<String> fileNames, String passkey) throws Exception {

        fileNames.forEach(fileName ->{
//            Path encryptedFilePath = Paths.get(encryptedDir, fileName);
            Path encryptedFilePath = Paths.get(fileName);
            if (!Files.exists(encryptedFilePath)) {
                logger.error("Encrypted file not found at: {}", encryptedFilePath.toAbsolutePath());
                try {
                    throw new FileNotFoundException("Encrypted file not found: " + fileName +
                            " (Expected at: " + encryptedFilePath.toAbsolutePath() + ")");
                } catch (FileNotFoundException e) {
                    throw new RuntimeException(e);
                }
            }

            byte[] encryptedData = null;
            try {
                encryptedData = Files.readAllBytes(encryptedFilePath);
                byte[] decryptedData = encryptionService.decryptData(encryptedData, passkey);

                // Extract original filename (remove .enc extension and UUID)
                String originalFileName = extractOriginalFileNameV1(fileName);

                Path path = Path.of(this.uploadDir, originalFileName);
                Files.write(path, decryptedData);

            } catch (IOException e) {
                throw new RuntimeException(e);
            } catch (Exception e) {
                throw new RuntimeException(e);
            }

            // Decrypt the data
        });
//        return new FileProcessingResult(
//                encryptedFileName,
//                encryptedFilePath.toString(),
//                originalFileName,
//                decryptedData.length,
//                encryptedData.length,
//                null,
//                decryptedData
//        );
    }

    /**
     * Get file as byte array for download
     */
    public byte[] getFileBytes(String filePath) throws IOException {
        Path path = Paths.get(filePath);
        if (!Files.exists(path)) {
            throw new FileNotFoundException("File not found: " + path.toAbsolutePath());
        }
        return Files.readAllBytes(path);
    }

    /**
     * Delete encrypted file
     */
    public boolean deleteFile(String fileName) {
        try {
            Path filePath = Paths.get(encryptedDir, fileName);
            boolean deleted = Files.deleteIfExists(filePath);
            if (deleted) {
                logger.info("Deleted file: {}", filePath.toAbsolutePath());
            } else {
                logger.warn("File not found for deletion: {}", filePath.toAbsolutePath());
            }
            return deleted;
        } catch (IOException e) {
            logger.error("Error deleting file: {}", fileName, e);
            return false;
        }
    }

    /**
     * List all encrypted files
     */
    public String[] listEncryptedFiles() throws IOException {
        Path directory = Paths.get(encryptedDir);
        if (!Files.exists(directory) || !Files.isDirectory(directory)) {
            logger.warn("Encrypted directory does not exist: {}", directory.toAbsolutePath());
            return new String[0];
        }

        try (Stream<Path> paths = Files.list(directory)) {
            return paths
                    .filter(Files::isRegularFile)
                    .map(Path::getFileName)
                    .map(Path::toString)
                    .filter(name -> name.endsWith(".enc"))
                    .toArray(String[]::new);
        }
    }

    /**
     * Check if directories are properly configured
     */
    public boolean checkDirectoriesExist() {
        File uploadDirFile = new File(uploadDir);
        File encryptedDirFile = new File(encryptedDir);

        boolean uploadExists = uploadDirFile.exists() && uploadDirFile.isDirectory();
        boolean encryptedExists = encryptedDirFile.exists() && encryptedDirFile.isDirectory();

        logger.info("Upload directory exists: {} ({})", uploadExists, uploadDirFile.getAbsolutePath());
        logger.info("Encrypted directory exists: {} ({})", encryptedExists, encryptedDirFile.getAbsolutePath());

        return uploadExists && encryptedExists;
    }

    private void createDirectoryIfNotExists(String directory) {
        try {
            Path dirPath = Paths.get(directory);
            if (!Files.exists(dirPath)) {
                Files.createDirectories(dirPath);
                logger.info("Created directory: {}", dirPath.toAbsolutePath());
            } else {
                logger.debug("Directory already exists: {}", dirPath.toAbsolutePath());
            }
        } catch (IOException e) {
            logger.error("Failed to create directory: {}", directory, e);
            throw new RuntimeException("Failed to create directory: " + directory, e);
        }
    }

    private String generateEncryptedFileName(String originalFileName) {
        String baseName = FilenameUtils.removeExtension(originalFileName);
        String extension = FilenameUtils.getExtension(originalFileName);
        String uuid = UUID.randomUUID().toString().substring(0, 8);

        if (extension.isEmpty()) {
            return baseName + "_" + uuid + ".enc";
        } else {
            return baseName + "_" + uuid + "." + extension + ".enc";
        }
    }

    private String extractOriginalFileName(String encryptedFileName) {
        if (encryptedFileName.endsWith(".enc")) {
            String withoutEnc = encryptedFileName.substring(0, encryptedFileName.lastIndexOf(".enc"));
            // Remove UUID part (last 9 characters: _xxxxxxxx)
            int lastUnderscore = withoutEnc.lastIndexOf("_");
            if (lastUnderscore > 0 && withoutEnc.length() - lastUnderscore == 9) {
                return withoutEnc.substring(0, lastUnderscore);
            }
            return withoutEnc;
        }
        return encryptedFileName;
    }

    private String extractOriginalFileNameV1(String encryptedFileName) {
        if (encryptedFileName.endsWith(".enc")) {
            String withoutEnc = encryptedFileName.substring(0, encryptedFileName.lastIndexOf(".enc"));
            // Remove UUID part (last 9 characters: _xxxxxxxx)
//            int lastUnderscore = withoutEnc.lastIndexOf("\\");
//            if (lastUnderscore > 0 && withoutEnc.length() - lastUnderscore == 9) {
//                return withoutEnc.substring(0, lastUnderscore);
//            }
           return withoutEnc.substring(withoutEnc.lastIndexOf("\\") + 1, withoutEnc.length());
        }
        return encryptedFileName;
    }

    public List<String> scanAllFilesFormFolder(FIlesOperationDto fIlesOperationDto) {
        return listFileForFolder(new File(fIlesOperationDto.getFolderPath()));
    }

    private List<String> listFileForFolder(File folder) {

        List<String> allFiles = new ArrayList<>();

        File[] files = folder.listFiles();
        if (files != null) {
            for (File file : files) {
                if (file.isFile()) {
                    System.out.println("File: " + file.getName() + "and path " + file.getAbsoluteFile());
                    allFiles.add(file.getAbsolutePath());
                } else if (file.isDirectory()) {
                    listFileForFolder(file);
                }
            }
        }
        return allFiles;
    }


    /**
     * Result class for file processing operations
     */
    public static class FileProcessingResult {
        private final String encryptedFileName;
        private final String encryptedFilePath;
        private final String originalFileName;
        private final long originalSize;
        private final long encryptedSize;
        private final String base64Data;
        private final byte[] decryptedData;

        public FileProcessingResult(String encryptedFileName, String encryptedFilePath,
                                    String originalFileName, long originalSize, long encryptedSize,
                                    String base64Data) {
            this(encryptedFileName, encryptedFilePath, originalFileName, originalSize,
                    encryptedSize, base64Data, null);
        }

        public FileProcessingResult(String encryptedFileName, String encryptedFilePath,
                                    String originalFileName, long originalSize, long encryptedSize,
                                    String base64Data, byte[] decryptedData) {
            this.encryptedFileName = encryptedFileName;
            this.encryptedFilePath = encryptedFilePath;
            this.originalFileName = originalFileName;
            this.originalSize = originalSize;
            this.encryptedSize = encryptedSize;
            this.base64Data = base64Data;
            this.decryptedData = decryptedData;
        }

        // Getters
        public String getEncryptedFileName() {
            return encryptedFileName;
        }

        public String getEncryptedFilePath() {
            return encryptedFilePath;
        }

        public String getOriginalFileName() {
            return originalFileName;
        }

        public long getOriginalSize() {
            return originalSize;
        }

        public long getEncryptedSize() {
            return encryptedSize;
        }

        public String getBase64Data() {
            return base64Data;
        }

        public byte[] getDecryptedData() {
            return decryptedData;
        }
    }
}
