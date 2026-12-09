# ProVerif 2.05 for the formal/ models (S32). ProVerif is not packaged for Debian or Ubuntu,
# so it is built from opam. The base image is pinned by digest.
#
#   docker build -t unsaid-proverif formal/
#   formal/run.sh            # uses this image when `proverif` is not on PATH
FROM ocaml/opam:debian-12-ocaml-4.14@sha256:ceac7df6053dc8e56a803f814c685c660a323cbd16d083b2fa8b78e9427cf13e
RUN opam update && opam install -y --confirm-level=unsafe-yes proverif.2.05
WORKDIR /models
ENTRYPOINT ["opam", "exec", "--", "proverif"]
