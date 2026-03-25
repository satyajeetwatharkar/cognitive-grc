"""
rag_pipeline.py - RAG (Retrieval-Augmented Generation) pipeline.

Responsibilities:
  1. Ingest PDF/text compliance framework documents and internal policies.
  2. Chunk, embed, and store them in ChromaDB.
  3. Provide a retriever interface for the Compliance Brain to query.
"""

import os
import logging
from pathlib import Path
from typing import List

from langchain_community.document_loaders import PyPDFLoader, TextLoader, DirectoryLoader
from langchain_text_splitters import RecursiveCharacterTextSplitter
from langchain_google_genai import GoogleGenerativeAIEmbeddings
from langchain_chroma import Chroma
from langchain_core.documents import Document

from config import settings

logger = logging.getLogger(__name__)


class RagPipeline:
    """
    Manages document ingestion into ChromaDB and exposes a retriever
    for downstream LLM queries.
    """

    def __init__(self):
        self._embeddings = GoogleGenerativeAIEmbeddings(
            model="models/gemini-embedding-001",
            google_api_key=settings.GOOGLE_API_KEY,
        )
        self._vector_store: Chroma | None = None
        self._persist_dir = settings.CHROMA_PERSIST_DIR
        self._collection = settings.CHROMA_COLLECTION_NAME

        # Ensure chromadb persist directory exists
        Path(self._persist_dir).mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def initialize(self):
        """
        Connect to (or create) the ChromaDB collection.
        Call once at startup before ingesting or retrieving.
        """
        logger.info("Initializing ChromaDB vector store at: %s", self._persist_dir)
        self._vector_store = Chroma(
            collection_name=self._collection,
            embedding_function=self._embeddings,
            persist_directory=self._persist_dir,
        )
        count = self._vector_store._collection.count()
        logger.info("ChromaDB ready. Documents in store: %d", count)
        return self

    def ingest_directory(self, directory: str, glob: str = "**/*.pdf") -> int:
        """
        Load all PDFs (or files matching glob) from a directory,
        chunk them, and upsert into ChromaDB.

        Returns the number of new chunks added.
        """
        self._ensure_initialized()
        dir_path = Path(directory)
        if not dir_path.exists():
            logger.warning("Ingestion directory does not exist: %s", directory)
            return 0

        docs: List[Document] = []

        # Load PDFs
        pdf_files = list(dir_path.glob("**/*.pdf"))
        for pdf_file in pdf_files:
            logger.info("Loading PDF: %s", pdf_file.name)
            loader = PyPDFLoader(str(pdf_file))
            docs.extend(loader.load())

        # Load plain text / markdown files
        txt_files = list(dir_path.glob("**/*.txt")) + list(dir_path.glob("**/*.md"))
        for txt_file in txt_files:
            logger.info("Loading text file: %s", txt_file.name)
            loader = TextLoader(str(txt_file), encoding="utf-8")
            docs.extend(loader.load())

        if not docs:
            logger.info("No documents found in: %s", directory)
            return 0

        chunks = self._chunk_documents(docs)
        logger.info("Ingesting %d chunks from %d documents...", len(chunks), len(docs))
        self._vector_store.add_documents(chunks)
        logger.info("Ingestion complete.")
        return len(chunks)

    def ingest_text(self, text: str, metadata: dict = None) -> int:
        """
        Directly ingest a raw text string (e.g. a generated policy draft).
        Returns the number of chunks added.
        """
        self._ensure_initialized()
        doc = Document(page_content=text, metadata=metadata or {})
        chunks = self._chunk_documents([doc])
        self._vector_store.add_documents(chunks)
        return len(chunks)

    def get_retriever(self, k: int = 5):
        """
        Return a LangChain retriever that fetches the top-k most
        relevant chunks for a query.
        """
        self._ensure_initialized()
        return self._vector_store.as_retriever(
            search_type="similarity", search_kwargs={"k": k}
        )

    def similarity_search(self, query: str, k: int = 5) -> List[Document]:
        """Convenience wrapper for direct similarity searches."""
        self._ensure_initialized()
        return self._vector_store.similarity_search(query, k=k)

    async def asimilarity_search(self, query: str, k: int = 5) -> List[Document]:
        """Convenience wrapper for async similarity searches."""
        self._ensure_initialized()
        return await self._vector_store.asimilarity_search(query, k=k)

    def collection_count(self) -> int:
        """Return the number of document chunks currently stored."""
        self._ensure_initialized()
        return self._vector_store._collection.count()

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _chunk_documents(self, docs: List[Document]) -> List[Document]:
        splitter = RecursiveCharacterTextSplitter(
            chunk_size=1000,
            chunk_overlap=150,
            length_function=len,
        )
        return splitter.split_documents(docs)

    def _ensure_initialized(self):
        if self._vector_store is None:
            raise RuntimeError(
                "RagPipeline not initialized. Call .initialize() first."
            )
