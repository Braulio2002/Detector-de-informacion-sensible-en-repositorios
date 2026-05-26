from app.application.services.entropy_detector_service import EntropyDetectorService

def test_shannon_entropy_math():
    """Valida los fundamentos matemáticos del cálculo de entropía de Shannon."""
    detector = EntropyDetectorService()
    
    # Una cadena repetitiva tiene entropía absoluta de 0.0
    assert detector.calculate_entropy("aaaaaaaaaaaa") == 0.0
    
    # Cadenas de caracteres aleatorios no repetitivos tienen entropías altas
    assert detector.calculate_entropy("abcdefghijklmnopqrstuvwxyz") > 4.0

def test_discover_random_hashes():
    """Valida la detección de hashes aleatorios sospechosos (tokens, claves)."""
    detector = EntropyDetectorService()
    line_with_hash = 'const apiKey = "xY9zT8wP2qV5mK3nJ7hB9fC0aD4"'
    
    hits = detector.find_high_entropy_strings(line_with_hash)
    assert len(hits) == 1
    word, entropy = hits[0]
    assert word == "xY9zT8wP2qV5mK3nJ7hB9fC0aD4"
    assert entropy >= 4.0

def test_discard_programming_jargon():
    """Valida que palabras de uso común en desarrollo no disparen falsos positivos."""
    detector = EntropyDetectorService()
    # 'import', 'package', 'devDependencies' etc. no deben calificarse de secretos
    source_lines = [
        'import { useState } from "react";',
        'package main',
        'public class ApplicationController {'
    ]
    for line in source_lines:
        hits = detector.find_high_entropy_strings(line)
        assert len(hits) == 0
